import io
from datetime import timedelta
from pathlib import Path
from django.http import HttpResponse, JsonResponse, HttpResponseForbidden, FileResponse, Http404
from django.views.decorators.http import require_http_methods
from django.shortcuts import render, get_object_or_404
from django.core.files.base import ContentFile
import os
import secrets
import re
import requests
from urllib.parse import urlencode
from .github_errors import explain_exception, explain_response
import base64
import binascii
import hashlib
import hmac
import json
import uuid
import pyzipper
from django.conf import settings as _settings
from django.db.models import Q
from django.utils import timezone
from .forms import GenerateForm
from . import nextec
from . import branding
from .models import GithubRun
from PIL import Image
from urllib.parse import quote
from django.views.decorators.csrf import csrf_exempt
from .build_inputs import validate_build_inputs
from .forms import validate_generate_params

# get_png, download and save_custom_client build file paths from request values;
# only accept a UUID and a plain file name so "../" or absolute paths cannot escape png/ and exe/.
_UUID_RE = re.compile(r'^[0-9a-fA-F-]{36}$')
# o pacote cifrado com os dados do build chama-se secrets_<uuid do build>.zip (nome conhecido so por quem tem o uuid)
_ZIP_RE = re.compile(r'^secrets_[0-9a-fA-F-]{36}\.zip$')
# limite do arquivo que o GitHub devolve (exe, msi, deb...)
MAX_CLIENT_BYTES = 600 * 1024 * 1024
MAX_ARTWORK_BYTES = 3 * 1024 * 1024
MAX_ARTWORK_PIXELS = 16_000_000


def build_token(uuid_val):
    # Segredo por build: vai dentro do pacote cifrado (secrets.json) e o workflow o devolve em "Authorization: Bearer".
    # Sem ele, quem nao rodou o build nao consegue gravar arquivo no servidor.
    return hmac.new(_settings.SECRET_KEY.encode(), ('rdgen-build:' + uuid_val).encode(), hashlib.sha256).hexdigest()
_NAME_RE = re.compile(r'^[\w.-]+$')

def _safe_parts(uuid_val, filename):
    if not uuid_val or not _UUID_RE.match(uuid_val):
        return False
    if filename is not None and (not _NAME_RE.match(filename) or filename.startswith('.')):
        return False
    return True


def generate_custom_client(params, full_url, created_by='', profile=''):
    """
    Core generation logic shared by web form and JSON API.

    Args:
        params: dict containing all configuration fields (keys match GenerateForm field names)
        full_url: the full URL of this service (protocol + host)

    Returns:
        dict with 'success' key. On success: also includes 'uuid', 'filename', 'platform', 'log_url'.
        On failure: includes 'error' and optionally 'status_code'.
    """
    problems = nextec.config_problems()
    if problems:
        return {'success': False, 'error': ' '.join(problems), 'status_code': 503}
    params, errors = validate_generate_params(params)
    if errors:
        return {'success': False, 'error': 'Invalid generation parameters.', 'status_code': 400}
    if nextec.is_configured() and not (params.get('key') or '').strip():
        return {'success': False, 'error': 'Chave publica do servidor ausente (NX_KEY ou NX_KEY_FILE).', 'status_code': 400}
    profile = profile or params.get('profile', '')
    if profile not in ('', 'default', 'client', 'analysts'):
        return {'success': False, 'error': 'Perfil inválido.', 'status_code': 400}
    # A versao do pacote e sempre a do gerador (rdgenerator/VERSION); valor enviado e ignorado.
    package_version = nextec.package_version()
    notes = params.get('notes', '')
    client_label = params.get('client_name', '')
    if (not isinstance(package_version, str) or len(package_version) > 32
            or not isinstance(notes, str) or len(notes) > 1000
            or not isinstance(client_label, str) or len(client_label) > 120):
        return {'success': False, 'error': 'Metadados da geração inválidos.', 'status_code': 400}
    if any(ord(char) < 32 and char not in '\t\n\r' for char in package_version + notes + client_label):
        return {'success': False, 'error': 'Metadados da geração inválidos.', 'status_code': 400}
    user_secret = params.get('sh_secret_field', '')
    selfhosted = (_settings.SH_SECRET == user_secret)
    platform = params.get('platform', 'windows')
    version = params.get('version', '1.5.0')
    delayFix = params.get('delayFix', True)
    xOffline = params.get('xOffline', False)
    hidecm = params.get('hidecm', False)
    removeNewVersionNotif = params.get('removeNewVersionNotif', False)
    server = params.get('serverIP', '')
    serverPort = params.get('serverPort', '')
    key = params.get('key', '')
    apiServer = params.get('apiServer', '')
    urlLink = params.get('urlLink', '')
    downloadLink = params.get('downloadLink', '')
    if not server:
        server = 'rs-ny.rustdesk.com' #default rustdesk server
    if not serverPort:
        serverPort = '21116' #default rustdesk rendezvous port
    if not key:
        key = 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=' #default rustdesk key
    if not apiServer:
        apiServer = server+":21114"
    if not urlLink:
        urlLink = "https://rustdesk.com"
    if not downloadLink:
        downloadLink = "https://rustdesk.com/download"
    direction = params.get('direction', 'both')
    installation = params.get('installation', 'installationY')
    settings = params.get('settings', 'settingsY')
    nx_agent = nextec.agent_enabled(params)
    appname = params.get('appname', '')
    if not appname:
        appname = "rustdesk"
    filename = params.get('exename', 'rustdesk')
    compname = params.get('compname', '')
    if not compname:
        compname = "Purslane Ltd"
    androidappid = params.get('androidappid', '')
    if not androidappid:
        androidappid = "com.carriez.flutter_hbb"
    compname = compname.replace("&","\\&")
    permPass = params.get('permanentPassword', '')
    theme = params.get('theme', 'system')
    themeDorO = params.get('themeDorO', 'default')
    passApproveMode = params.get('passApproveMode', 'password-click')
    denyLan = params.get('denyLan', False)
    enableDirectIP = params.get('enableDirectIP', False)
    autoClose = params.get('autoClose', False)
    permissionsDorO = params.get('permissionsDorO', 'default')
    permissionsType = params.get('permissionsType', 'custom')
    enableKeyboard = params.get('enableKeyboard', True)
    enableClipboard = params.get('enableClipboard', True)
    enableFileTransfer = params.get('enableFileTransfer', True)
    enableAudio = params.get('enableAudio', True)
    enableTCP = params.get('enableTCP', True)
    enableRemoteRestart = params.get('enableRemoteRestart', True)
    enableRecording = params.get('enableRecording', True)
    enableBlockingInput = params.get('enableBlockingInput', True)
    enableRemoteModi = params.get('enableRemoteModi', False)
    removeWallpaper = params.get('removeWallpaper', True)
    defaultManual = params.get('defaultManual', '')
    overrideManual = params.get('overrideManual', '')
    enablePrinter = params.get('enablePrinter', True)
    enableCamera = params.get('enableCamera', True)
    enableTerminal = params.get('enableTerminal', True)

    if all(char.isascii() for char in filename):
        filename = re.sub(r'[^\w\s-]', '_', filename).strip()
        filename = filename.replace(" ","_")
    else:
        filename = "rustdesk"
    if not all(char.isascii() for char in appname):
        appname = "rustdesk"
    myuuid = str(uuid.uuid4())

    try:
        iconfile = params.get('iconfile') or params.get('iconbase64') or nextec.default_image('icon')
        logofile = params.get('logofile') or params.get('logobase64') or nextec.default_image('logo')
        logolightfile = nextec.default_image('logo_light')
        logodarkfile = nextec.default_image('logo_dark')
        privacyfile = params.get('privacyfile') or params.get('privacybase64') or nextec.default_image('privacy')
        iconlink = save_png(iconfile, myuuid, full_url, 'icon.png')
        logolink = save_png(logofile, myuuid, full_url, 'logo.png')
        logolightlink = save_png(logolightfile, myuuid, full_url, 'logo_light.png')
        logodarklink = save_png(logodarkfile, myuuid, full_url, 'logo_dark.png')
        privacylink = save_png(privacyfile, myuuid, full_url, 'privacy.png')
    except ValueError as exc:
        return {'success': False, 'error': str(exc), 'status_code': 400}
    iconlink_url, iconlink_uuid, iconlink_file = iconlink or ('false', 'false', 'false')
    logolink_url, logolink_uuid, logolink_file = logolink or ('false', 'false', 'false')
    logolightlink_url, logolightlink_uuid, logolightlink_file = logolightlink or ('false', 'false', 'false')
    logodarklink_url, logodarklink_uuid, logodarklink_file = logodarklink or ('false', 'false', 'false')
    privacylink_url, privacylink_uuid, privacylink_file = privacylink or ('false', 'false', 'false')

    ###create the custom.txt json here and send in as inputs below
    decodedCustom = {}
    if direction != "both":
        decodedCustom['conn-type'] = direction
    if installation == "installationN":
        decodedCustom['disable-installation'] = 'Y'
    # Com o agente, "Desativar configuracoes" vira opcoes hide-* (disable-settings bloquearia o --password do agente).
    lock_root, lock_override = nextec.settings_lock(nx_agent, settings == "settingsN")
    decodedCustom.update(lock_root)
    if appname.lower() != "rustdesk":
        decodedCustom['app-name'] = appname
    decodedCustom['override-settings'] = dict(lock_override)
    decodedCustom['default-settings'] = {}
    if permPass != "":
        decodedCustom['password'] = permPass
    if theme != "system":
        if themeDorO == "default":
            if platform == "windows-x86":
                decodedCustom['default-settings']['allow-darktheme'] = 'Y' if theme == "dark" else 'N'
            else:
                decodedCustom['default-settings']['theme'] = theme
        elif themeDorO == "override":
            if platform == "windows-x86":
                decodedCustom['override-settings']['allow-darktheme'] = 'Y' if theme == "dark" else 'N'
            else:
                decodedCustom['override-settings']['theme'] = theme
    decodedCustom['enable-lan-discovery'] = 'N' if denyLan else 'Y'
    #decodedCustom['direct-server'] = 'Y' if enableDirectIP else 'N'
    decodedCustom['allow-auto-disconnect'] = 'Y' if autoClose else 'N'

    if permissionsDorO == "default":
        decodedCustom['default-settings']['access-mode'] = permissionsType
        decodedCustom['default-settings']['enable-keyboard'] = 'Y' if enableKeyboard else 'N'
        decodedCustom['default-settings']['enable-clipboard'] = 'Y' if enableClipboard else 'N'
        decodedCustom['default-settings']['enable-file-transfer'] = 'Y' if enableFileTransfer else 'N'
        decodedCustom['default-settings']['enable-audio'] = 'Y' if enableAudio else 'N'
        decodedCustom['default-settings']['enable-tunnel'] = 'Y' if enableTCP else 'N'
        decodedCustom['default-settings']['enable-remote-restart'] = 'Y' if enableRemoteRestart else 'N'
        decodedCustom['default-settings']['enable-record-session'] = 'Y' if enableRecording else 'N'
        decodedCustom['default-settings']['enable-block-input'] = 'Y' if enableBlockingInput else 'N'
        decodedCustom['default-settings']['allow-remote-config-modification'] = 'Y' if enableRemoteModi else 'N'
        decodedCustom['default-settings']['direct-server'] = 'Y' if enableDirectIP else 'N'
        decodedCustom['default-settings']['verification-method'] = 'use-permanent-password' if hidecm else 'use-both-passwords'
        decodedCustom['default-settings']['approve-mode'] = passApproveMode
        decodedCustom['default-settings']['allow-hide-cm'] = 'Y' if hidecm else 'N'
        decodedCustom['default-settings']['allow-remove-wallpaper'] = 'Y' if removeWallpaper else 'N'
        decodedCustom['default-settings']['enable-remote-printer'] = 'Y' if enablePrinter else 'N'
        decodedCustom['default-settings']['enable-camera'] = 'Y' if enableCamera else 'N'
        decodedCustom['default-settings']['enable-terminal'] = 'Y' if enableTerminal else 'N'
        

    else:
        decodedCustom['override-settings']['access-mode'] = permissionsType
        decodedCustom['override-settings']['enable-keyboard'] = 'Y' if enableKeyboard else 'N'
        decodedCustom['override-settings']['enable-clipboard'] = 'Y' if enableClipboard else 'N'
        decodedCustom['override-settings']['enable-file-transfer'] = 'Y' if enableFileTransfer else 'N'
        decodedCustom['override-settings']['enable-audio'] = 'Y' if enableAudio else 'N'
        decodedCustom['override-settings']['enable-tunnel'] = 'Y' if enableTCP else 'N'
        decodedCustom['override-settings']['enable-remote-restart'] = 'Y' if enableRemoteRestart else 'N'
        decodedCustom['override-settings']['enable-record-session'] = 'Y' if enableRecording else 'N'
        decodedCustom['override-settings']['enable-block-input'] = 'Y' if enableBlockingInput else 'N'
        decodedCustom['override-settings']['allow-remote-config-modification'] = 'Y' if enableRemoteModi else 'N'
        decodedCustom['override-settings']['direct-server'] = 'Y' if enableDirectIP else 'N'
        decodedCustom['override-settings']['verification-method'] = 'use-permanent-password' if hidecm else 'use-both-passwords'
        decodedCustom['override-settings']['approve-mode'] = passApproveMode
        decodedCustom['override-settings']['allow-hide-cm'] = 'Y' if hidecm else 'N'
        decodedCustom['override-settings']['allow-remove-wallpaper'] = 'Y' if removeWallpaper else 'N'
        decodedCustom['override-settings']['enable-remote-printer'] = 'Y' if enablePrinter else 'N'
        decodedCustom['override-settings']['enable-camera'] = 'Y' if enableCamera else 'N'
        decodedCustom['override-settings']['enable-terminal'] = 'Y' if enableTerminal else 'N'

    # Every Nextec client must use our rendezvous and API servers. The API
    # server registers and updates the device in the management console. Gating
    # these settings on direction leaves the default "both" client unregistered.
    decodedCustom['override-settings']['custom-rendezvous-server'] = server
    decodedCustom['override-settings']['api-server'] = apiServer

    if defaultManual:
        for line in defaultManual.splitlines():
            if '=' in line:
                k, value = line.split('=', 1)
                decodedCustom['default-settings'][k.strip()] = value.strip()

    if overrideManual:
        for line in overrideManual.splitlines():
            if '=' in line:
                k, value = line.split('=', 1)
                decodedCustom['override-settings'][k.strip()] = value.strip()
    
    decodedCustomJson = json.dumps(decodedCustom)

    string_bytes = decodedCustomJson.encode("ascii")
    base64_bytes = base64.b64encode(string_bytes)
    encodedCustom = base64_bytes.decode("ascii")

    ####from here run the github action, we need user, repo, access token.
    if platform == 'windows':
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-windows.yml/dispatches'
        if selfhosted:
            url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/sh-generator-windows.yml/dispatches'
    if platform == 'windows-x86':
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-windows-x86.yml/dispatches'
    elif platform == 'linux':
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-linux.yml/dispatches'
    elif platform == 'android':
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-android.yml/dispatches'
    elif platform == 'macos':
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-macos.yml/dispatches'
    else:
        url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-windows.yml/dispatches'
        if selfhosted:
            url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/sh-generator-windows.yml/dispatches'

    inputs_raw = {
        "server":server,
        "serverPort":serverPort,
        "key":key,
        "apiServer":apiServer,
        "custom":encodedCustom,
        "uuid":myuuid,
        "token":build_token(myuuid),
        "iconlink_url":iconlink_url,
        "iconlink_uuid":iconlink_uuid,
        "iconlink_file":iconlink_file,
        "logolink_url":logolink_url,
        "logolink_uuid":logolink_uuid,
        "logolink_file":logolink_file,
        "logolightlink_url":logolightlink_url,
        "logolightlink_uuid":logolightlink_uuid,
        "logolightlink_file":logolightlink_file,
        "logodarklink_url":logodarklink_url,
        "logodarklink_uuid":logodarklink_uuid,
        "logodarklink_file":logodarklink_file,
        "privacylink_url":privacylink_url,
        "privacylink_uuid":privacylink_uuid,
        "privacylink_file":privacylink_file,
        "appname":appname,
        "shortcutname": (params.get('shortcutname') or '').strip(),
        "genurl":_settings.GENURL,
        "urlLink":urlLink,
        "downloadLink":downloadLink,
        "delayFix": 'true' if delayFix else 'false',
        "rdgen":'true',
        "xOffline": 'true' if xOffline else 'false',
        "removeNewVersionNotif": 'true' if removeNewVersionNotif else 'false',
        "compname": compname,
        "androidappid":androidappid,
        "filename":filename,
        "package_version": package_version,
        # inclui o agente Nextec no pacote; independe do nome do app (workflows leem env.nx_agent)
        "nx_agent": 'true' if nx_agent else 'false',
    }

    # Chave de inscricao global: vem so do ambiente, entra apenas no pacote cifrado do build (nunca em banco/log/resposta).
    enroll_key = nextec.resolve_enroll_key()
    enrollment_problem = nextec.enrollment_warning(apiServer, key=enroll_key)
    if not enrollment_problem:
        inputs_raw['enroll_key'] = enroll_key
        inputs_raw['enroll_panel'] = nextec.enroll_panel(apiServer)
    # sem servidor Nextec configurado o gerador e o original: nao ha o que avisar
    avisos = [enrollment_problem] if enrollment_problem and nextec.is_configured() else []

    try:
        validate_build_inputs(inputs_raw)
    except ValueError as exc:
        return {'success': False, 'error': str(exc), 'status_code': 400}

    temp_json_path = f"data_{uuid.uuid4()}.json"
    zip_filename = f"secrets_{myuuid}.zip"
    zip_path = "temp_zips/%s" % (zip_filename)
    Path("temp_zips").mkdir(parents=True, exist_ok=True)

    with open(temp_json_path, "w") as f:
        json.dump(inputs_raw, f)

    with pyzipper.AESZipFile(zip_path, 'w', compression=pyzipper.ZIP_LZMA, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(_settings.ZIP_PASSWORD.encode())
        zf.write(temp_json_path, arcname="secrets.json")

    if os.path.exists(temp_json_path):
        os.remove(temp_json_path)

    zipJson = {}
    zipJson['url'] = full_url
    zipJson['file'] = zip_filename

    zip_url = json.dumps(zipJson)

    data = {
        "ref":_settings.GHBRANCH,
        "inputs":{
            "version":version,
            "zip_url":zip_url
        },
        "return_run_details": True
    } 
    headers = {
        'Accept':  'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2026-03-10'
    }
    new_github_run = GithubRun(
        uuid=myuuid,
        filename=filename,
        platform=platform,
        status="Starting generator...please wait",
        created_by=created_by,
        client_name=(client_label.strip() or appname or filename)[:120],
        profile=profile,
        rustdesk_version=str(version)[:32],
        package_version=package_version.strip(),
        generator_version=nextec.product_version(),
        notes=notes.strip(),
    )
    # Register before dispatch so rejected/failed submissions remain visible in history.
    new_github_run.save(force_insert=True)
    try:
        response = _dispatch(url, data, headers, timeout=(5, 30))
        if response.status_code == 200:
            github_data = response.json()
            if not github_data.get('workflow_run_id'):
                new_github_run.status = 'submission_unknown'
                new_github_run.submission_error = 'O GitHub pode ter aceitado a geração, mas não retornou o identificador. Verifique o histórico antes de tentar novamente.'
                new_github_run.save(update_fields=['status', 'submission_error'])
                return {'success': False, 'error': 'GitHub did not return the workflow run ID.', 'status_code': 502}
            new_github_run.github_run_id = github_data.get('workflow_run_id')
            new_github_run.status = "in_progress"
            new_github_run.save(update_fields=['github_run_id', 'status'])

            return {
                "success": True,
                "uuid": myuuid,
                "filename": filename,
                "platform": platform,
                "log_url": github_data.get('html_url'),
                "enrollment": bool(enroll_key),
                "avisos": avisos,
            }
        else:
            info = explain_response(response)
            new_github_run.status = 'submission_unknown' if info['uncertain'] else 'failure'
            new_github_run.submission_error = f"{info['title']}. {info['message']}"
            new_github_run.save(update_fields=['status', 'submission_error'])
            return _start_failure(info, 502 if info['uncertain'] else 424)
    except Exception as exc:
        info = explain_exception(exc)
        new_github_run.status = 'submission_unknown'
        new_github_run.submission_error = f"{info['title']}. {info['message']}"
        new_github_run.save(update_fields=['status', 'submission_error'])
        return _start_failure(info, 502)


def _dispatch(url, data, headers, **kwargs):
    """Dispara o workflow com o token vigente. Se o GitHub recusar o token (401: revogado, App removido), faz UMA nova
    tentativa com um token renovado pelo painel ou com a reserva. Os cabecalhos de quem chama nao guardam o token."""
    token = nextec.github_token()
    response = requests.post(url, json=data, headers={**headers, 'Authorization': 'Bearer ' + token}, **kwargs)
    if getattr(response, 'status_code', 0) == 401:
        retry = nextec.github_token_after_rejection(token)
        if retry:
            response = requests.post(url, json=data, headers={**headers, 'Authorization': 'Bearer ' + retry}, **kwargs)
    return response


def _start_failure(info, status_code):
    """Falha ao iniciar a geracao, no mesmo formato para a pagina e para a API."""
    return {
        'success': False,
        'error': f"{info['title']}. {info['message']}",
        'error_code': info['code'],
        'title': info['title'],
        'message': info['message'],
        'action': info['action'],
        'detail': info['detail'],
        'status_code': status_code,
    }


# O GitHub encerra qualquer job hospedado em 6 h: passadas 12 h sem conclusão, o build não termina mais.
STALE_AFTER = timedelta(hours=12)
_FAILED_STATUS = ('failure', 'cancelled', 'timed_out', 'skipped', 'action_required', 'submission_failed',
                  'submission_unknown')


def _is_stale(run):
    """Parado: criado há mais de 12 h. Sem data de criação (linha anterior ao campo) também conta como parado."""
    return run.created_at is None or timezone.now() - run.created_at > STALE_AFTER


def _effective_status(run, status, filename=None, platform=None):
    """Status que a tela, a API e o painel devem ver: build que não vai mais terminar sai como falha.

    Erro de envio vira submission_failed e build parado há mais de 12 h vira timed_out. Sem isso, a consulta ao
    GitHub falhando (token vencido) deixava o item "em andamento" para sempre, embora o servidor já o contasse
    como falha e aceitasse excluir.
    """
    if status in ('success', 'incomplete') or status in _FAILED_STATUS:
        return status
    if run.submission_error:
        return 'submission_failed'
    if _is_stale(run):
        # O status só vira success quando alguém consulta o GitHub. Instalador recebido prova que o build terminou,
        # mesmo que ninguém tenha aberto a página depois: não chamar de falha o que está pronto para baixar.
        filename = filename or run.filename
        platform = platform or run.platform
        files = _received_files(run.uuid, filename) if filename else []
        if files:
            return 'incomplete' if _missing_files(platform, filename, files) else 'success'
        return 'timed_out'
    return status


def _missing_files(platform, filename, files):
    """Instaladores esperados que não chegaram ao servidor (Windows: .exe e .msi; demais: ao menos um arquivo)."""
    if not filename:
        return ['arquivo do instalador']
    names = {item['name'] for item in files}
    if platform == 'windows':
        return [filename + ext for ext in ('.exe', '.msi') if filename + ext not in names]
    return [] if files else ['arquivo do instalador']


def _get_run_status(uuid_val, filename='', platform='', include_progress=False):
    """
    Core status-check logic shared by web form and JSON API.

    Args:
        uuid_val: the UUID string of the generation run

    Returns:
        dict with 'found', 'status', 'github_log_url', and optionally 'gh_run'.
        If not found, 'found' is False.
    """
    try:
        gh_run = GithubRun.objects.get(uuid=uuid_val)
    except GithubRun.DoesNotExist:
        return {"found": False}

    github_log_url = (f"https://github.com/{_settings.GHUSER}/{_settings.REPONAME}/actions/runs/{gh_run.github_run_id}"
                      if gh_run.github_run_id else '')

    # Sem identificador do run (envio que falhou ou ficou incerto) não há o que perguntar ao GitHub.
    if gh_run.github_run_id and gh_run.status not in ['success', 'failure', 'cancelled', 'timed_out', 'skipped',
                                                      'action_required']:
        headers = {
            "Authorization": f"Bearer {nextec.github_token(use_cache=True)}",
            "Accept": "application/vnd.github+json"
        }
        api_url = f"https://api.github.com/repos/{_settings.GHUSER}/{_settings.REPONAME}/actions/runs/{gh_run.github_run_id}"
        
        try:
            gh_response = requests.get(api_url, headers=headers, timeout=(5, 30))
            if gh_response.status_code == 200:
                gh_data = gh_response.json()
                
                if gh_data['status'] == 'completed':
                    gh_run.status = gh_data['conclusion']
                    gh_run.save()
        except Exception as e:
            print(f"Error checking GitHub: {e}")

    filename = gh_run.filename or filename
    platform = gh_run.platform or platform
    files = _received_files(uuid_val, filename) if filename else []
    missing = []
    status = _effective_status(gh_run, gh_run.status, filename, platform)
    if status in ('success', 'incomplete'):
        missing = _missing_files(platform, filename, files)
        status = 'incomplete' if missing else 'success'
    progress = None
    if include_progress:
        from .progress import workflow_progress
        jobs = []
        token = nextec.github_token(use_cache=True) if status != 'success' and gh_run.github_run_id else ''
        if token:
            try:
                response = requests.get(github_log_url.replace('https://github.com/', 'https://api.github.com/repos/') + '/jobs?per_page=100',
                                        headers={'Authorization': f'Bearer {token}'}, timeout=(5, 10))
                if response.status_code == 200:
                    jobs = response.json().get('jobs', [])
            except (requests.RequestException, ValueError):
                pass
        progress = workflow_progress(jobs, status, bool(files) and not missing)
        if status != gh_run.status and status in _FAILED_STATUS and not progress['failed_step']:
            # Falha decidida aqui (parado ou erro de envio): uma etapa "em andamento" no GitHub não vale mais.
            progress['stage'] = 'Geração interrompida'
    return {
        "found": True,
        "progress": progress,
        "status": status,
        "github_log_url": github_log_url,
        "gh_run": gh_run,
        "filename": filename,
        "platform": platform,
        "files": files,
        "missing_files": missing,
    }


def _received_files(uuid_val, filename):
    from urllib.parse import urlencode
    if not _safe_parts(uuid_val or '', (filename or '') + '.exe'):
        return []
    directory = Path('exe') / uuid_val
    if not directory.is_dir():
        return []
    return [{'name': path.name, 'url': 'download?' + urlencode({'uuid': uuid_val, 'filename': path.name})}
            for path in sorted(directory.iterdir())
            if path.is_file() and path.stat().st_size > 0 and not path.is_symlink()
            and (path.name.startswith(filename + '.') or path.name.startswith(filename + '-'))
            and _safe_parts(uuid_val, path.name)]


# Campos do bloco principal; um erro fora deles abre a seção Avançado.
SIMPLE_FIELDS = {'exename', 'appname', 'shortcutname', 'client_name', 'package_version', 'profile', 'iconfile', 'notes', 'platform'}
# Mensagens destes campos são fixas em português (nunca ecoam o valor enviado).
SAFE_MESSAGE_FIELDS = {'exename', 'appname', 'shortcutname', 'client_name', 'serverPort', 'key', 'iconfile', 'compname'}


RETRY_FIELDS = ('exename', 'appname', 'shortcutname', 'client_name', 'profile', 'platform', 'notes')


def _retry_initial(source):
    """Campos simples que 'Tentar de novo' devolve ao formulario. Arquivos e segredos nunca voltam."""
    values = {}
    for name in RETRY_FIELDS:
        value = str(source.get(name, '') or '').strip()[:1000]
        if value:
            values[name] = value
    return values


DEFAULT_APP_NAME = 'Nextec-Connect'


def _form_initial(source):
    """Valores iniciais do formulario: o padrao Nextec de verdade (nao so placeholder), depois o ambiente e o retry.

    Em 'Tentar de novo' de um item antigo sem o nome do aplicativo guardado, o campo fica vazio para a pessoa conferir.
    """
    retry = _retry_initial(source)
    values = {'exename': DEFAULT_APP_NAME}
    if not retry.get('exename') or retry.get('appname'):
        values['appname'] = DEFAULT_APP_NAME
    values.update(nextec.initial())
    values.update(retry)
    return values


def generator_view(request):
    validation_errors = []
    field_errors = {}
    problems = nextec.config_problems()
    if problems:
        # sem token/senhas o build nao funciona: diz o que falta em vez de falhar adiante
        return render(request, 'config_problem.html', {'problems': problems}, status=503)
    if request.method == 'POST':
        form = GenerateForm(request.POST, request.FILES)
        if form.is_valid():
            params = form.cleaned_data
            full_url = f"{_settings.PROTOCOL}://{request.get_host()}{request.META.get('SCRIPT_NAME', '').rstrip('/')}"
            result = generate_custom_client(params, full_url, created_by=nextec.access_user(request))
            if result['success']:
                return render(request, 'waiting.html', {
                    'filename': result['filename'],
                    'uuid': result['uuid'],
                    'status': "Starting generator...please wait",
                    'platform': result['platform'],
                    'log_url': result['log_url'],
                    'avisos': result.get('avisos', []),
                })
            else:
                return render(request, 'start_error.html', {
                    'retry_query': urlencode(_retry_initial(request.POST)),
                    'title': result.get('title') or 'Não foi possível gerar o instalador',
                    'message': result.get('message') or result['error'],
                    'action': result.get('action', ''),
                    'detail': result.get('detail', ''),
                    'code': result.get('error_code', ''),
                }, status=result.get('status_code', 500))
    else:
        form = GenerateForm(initial=_form_initial(request.GET))
    if form.is_bound:
        for name, errors in form.errors.as_data().items():
            field = form.fields.get(name)
            label = field.label or name if field else 'Configuração'
            for error in errors:
                # Choice validators may interpolate untrusted submitted values.
                message = ('Escolha uma das opções disponíveis.' if error.code == 'invalid_choice'
                           else 'Revise o valor deste campo.')
                validation_errors.append({'label': label, 'message': message})
                field_errors.setdefault(name, message if error.code == 'invalid_choice' else (
                    error.message if name in SAFE_MESSAGE_FIELDS and '%' not in str(error.message) else message))
    #return render(request, 'maintenance.html')
    return render(request, 'generator.html', {
        'form': form,
        'product_version': nextec.product_version(),
        'branding_url': 'nextec/imagens/',
        'public_key_loaded': bool(nextec.server_defaults().get('key')),
        # chave ausente so e problema quando o servidor Nextec esta configurado (senao o campo e preenchido na mao)
        'key_problem': nextec.is_configured() and not nextec.server_defaults().get('key'),
        'locked_fields': nextec.locked_fields() if nextec.is_locked() else [],
        'server_locked': nextec.is_locked(),
        'saved_models_url': 'nextec/modelos/',
        'access_email': nextec.access_user(request),
        'enrollment_warning': nextec.enrollment_warning(nextec.server_defaults().get('apiServer', '')) if nextec.is_configured() else '',
        'validation_errors': validation_errors,
        'field_errors': field_errors,
        'advanced_open': bool(set(field_errors) - SIMPLE_FIELDS),
    }, status=400 if validation_errors else 200)


@require_http_methods(['GET', 'POST', 'DELETE'])
def saved_models_view(request):
    """Personal, non-secret generator presets kept in the RDGen database."""
    from .models import SavedModel
    from .forms import GenerateForm

    owner = nextec.access_user(request)
    if not owner:
        return JsonResponse({'error': 'Entre pelo acesso Nextec para usar modelos salvos.'}, status=403)
    presets = SavedModel.objects.filter(owner=owner)
    if request.method == 'GET':
        name = request.GET.get('name')
        if name:
            preset = presets.filter(name=name).first()
            return JsonResponse({'name': preset.name, 'settings': preset.settings}) if preset else JsonResponse({'error': 'Modelo não encontrado.'}, status=404)
        return JsonResponse({'models': list(presets.values('name', 'updated_at'))})

    try:
        payload = json.loads(request.body)
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({'error': 'JSON inválido.'}, status=400)
    if not isinstance(payload, dict):
        return JsonResponse({'error': 'Dados inválidos.'}, status=400)
    name = payload.get('name')
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
        return JsonResponse({'error': 'Informe um nome de até 80 caracteres.'}, status=400)
    name = name.strip()
    if request.method == 'DELETE':
        deleted, _ = presets.filter(name=name).delete()
        return JsonResponse({'deleted': bool(deleted)})
    settings = payload.get('settings')
    if not isinstance(settings, dict) or len(json.dumps(settings)) > 16000:
        return JsonResponse({'error': 'Modelo inválido ou grande demais.'}, status=400)
    excluded = {'key', 'permanentPassword', 'sh_secret_field', 'iconbase64', 'logobase64',
                'privacybase64', 'defaultManual', 'overrideManual'}
    allowed = set(GenerateForm.base_fields) - excluded
    clean = {key: value for key, value in settings.items()
             if key in allowed and isinstance(value, (str, bool)) and len(str(value)) <= 2000}
    SavedModel.objects.update_or_create(owner=owner, name=name, defaults={'settings': clean})
    return JsonResponse({'name': name, 'saved': True})


def check_for_file(request):
    filename = request.GET.get('filename')
    uuid = request.GET.get('uuid')
    platform = request.GET.get('platform')

    result = _get_run_status(uuid, filename, platform, include_progress=True)
    if not result['found']:
        from django.http import Http404
        raise Http404("Run not found")

    gh_run = result['gh_run']
    github_log_url = result['github_log_url']

    filename = result['filename']
    platform = result['platform']
    if result['status'] == "success":
        return render(request, 'generated.html', {
            'filename': filename, 
            'uuid': uuid, 
            'platform': platform,
            'files': result['files'],
            'panel_updates_url': (nextec.server_defaults().get('apiServer', '').rstrip('/') + '/_admin/#/user/updates')
                                 if nextec.server_defaults().get('apiServer') else '',
        })
        
    elif result['status'] in _FAILED_STATUS + ('incomplete',):
        return render(request, 'failure.html', {
            'log_url': github_log_url, 
            'filename': filename, 
            'uuid': uuid, 
            'platform': platform,
            'status': result['status'],
            'files': result['files'],
            'missing_files': result['missing_files'],
            'failed_step': (result.get('progress') or {}).get('failed_step', ''),
        })
        
    else:
        return render(request, 'waiting.html', {
            'filename': filename, 
            'uuid': uuid, 
            'status': gh_run.status, 
            'platform': platform, 
            'log_url': github_log_url
        })

def download(request):
    filename = request.GET.get('filename', '')
    uuid = request.GET.get('uuid', '')
    if not _safe_parts(uuid, filename):
        return HttpResponseForbidden("Invalid filename")
    file_path = os.path.join('exe', uuid, filename)
    try:
        return FileResponse(open(file_path, 'rb'), as_attachment=True, filename=filename,
                            content_type='application/octet-stream')
    except OSError:
        raise Http404('Client file not found')

def get_png(request):
    filename = request.GET.get('filename', '')
    uuid = request.GET.get('uuid', '')
    if not _safe_parts(uuid, filename):
        return HttpResponseForbidden("Invalid filename")
    file_path = os.path.join('png',uuid,filename)
    try:
        return FileResponse(open(file_path, 'rb'), content_type='image/png')
    except OSError:
        raise Http404('Image not found')

def create_github_run(myuuid):
    new_github_run = GithubRun(
        uuid=myuuid,
        status="Starting generator...please wait"
    )
    new_github_run.save()

@csrf_exempt
def update_github_run(request):
    data = json.loads(request.body)
    myuuid = data.get('uuid')
    mystatus = data.get('status')
    GithubRun.objects.filter(Q(uuid=myuuid)).update(status=mystatus)
    return HttpResponse('')

def resize_and_encode_icon(imagefile):
    maxWidth = 200
    try:
        with io.BytesIO() as image_buffer:
            for chunk in imagefile.chunks():
                image_buffer.write(chunk)
            image_buffer.seek(0)

            img = Image.open(image_buffer)
            imgcopy = img.copy()
    except (IOError, OSError):
        raise ValueError("Uploaded file is not a valid image format.")

    # Check if resizing is necessary
    if img.size[0] <= maxWidth:
        with io.BytesIO() as image_buffer:
            imgcopy.save(image_buffer, format=imagefile.content_type.split('/')[1])
            image_buffer.seek(0)
            return_image = ContentFile(image_buffer.read(), name=imagefile.name)
        return base64.b64encode(return_image.read())

    # Calculate resized height based on aspect ratio
    wpercent = (maxWidth / float(img.size[0]))
    hsize = int((float(img.size[1]) * float(wpercent)))

    # Resize the image while maintaining aspect ratio using LANCZOS resampling
    imgcopy = imgcopy.resize((maxWidth, hsize), Image.Resampling.LANCZOS)

    with io.BytesIO() as resized_image_buffer:
        imgcopy.save(resized_image_buffer, format=imagefile.content_type.split('/')[1])
        resized_image_buffer.seek(0)

        resized_imagefile = ContentFile(resized_image_buffer.read(), name=imagefile.name)

    # Return the Base64 encoded representation of the resized image
    resized64 = base64.b64encode(resized_imagefile.read())
    #print(resized64)
    return resized64
 
#the following is used when accessed from an external source, like the rustdesk api server
@csrf_exempt
def deprecated_generation(request):
    return JsonResponse({'error': 'Use /api/generate with Authorization: Bearer SH_SECRET.'}, status=410)


def startgh(request):
    #print(request)
    data_ = json.loads(request.body)
    ####from here run the github action, we need user, repo, access token.
    url = 'https://api.github.com/repos/'+_settings.GHUSER+'/'+_settings.REPONAME+'/actions/workflows/generator-'+data_.get('platform')+'.yml/dispatches'  
    data = {
        "ref": _settings.GHBRANCH,
        "inputs":{
            "server":data_.get('server'),
            "key":data_.get('key'),
            "apiServer":data_.get('apiServer'),
            "custom":data_.get('custom'),
            "uuid":data_.get('uuid'),
            "iconlink":data_.get('iconlink'),
            "logolink":data_.get('logolink'),
            "appname":data_.get('appname'),
            "extras":data_.get('extras'),
            "filename":data_.get('filename')
        }
    } 
    headers = {
        'Accept':  'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2026-03-10'
    }
    response = _dispatch(url, data, headers, timeout=(5, 30))
    print(response)
    return HttpResponse(status=204)

def save_png(file, uuid, domain, name):
    if not file:
        return None
    if not _safe_parts(uuid, name):
        raise ValueError('Identificador ou nome de imagem inválido.')

    if isinstance(file, str):
        value = file.strip()
        if value.startswith('data:'):
            header, separator, encoded = value.partition(',')
            if not separator or not header.lower().endswith(';base64'):
                raise ValueError('A imagem precisa estar em PNG com codificação Base64 válida.')
            if header[5:].split(';', 1)[0].lower() != 'image/png':
                raise ValueError('Envie imagens PNG para o ícone, logo e tela de privacidade.')
        else:
            encoded = value
        try:
            raw = base64.b64decode(''.join(encoded.split()), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError('A imagem enviada não está em Base64 válido.') from exc
    else:
        try:
            if hasattr(file, 'seek'):
                file.seek(0)
            raw = file.read()
            if hasattr(file, 'seek'):
                file.seek(0)
        except (AttributeError, OSError) as exc:
            raise ValueError('Não foi possível ler a imagem enviada.') from exc

    if not raw or len(raw) > MAX_ARTWORK_BYTES:
        raise ValueError('A imagem deve ter entre 1 byte e 3 MB.')
    try:
        with Image.open(io.BytesIO(raw)) as image:
            if image.format != 'PNG':
                raise ValueError('Envie imagens PNG para o ícone, logo e tela de privacidade.')
            if image.width * image.height > MAX_ARTWORK_PIXELS:
                raise ValueError('A imagem excede o limite de pixels permitido.')
            image.verify()
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError('O arquivo enviado não é uma imagem PNG válida.') from exc

    file_save_path = Path('png') / uuid / name
    file_save_path.parent.mkdir(parents=True, exist_ok=True)
    file_save_path.write_bytes(raw)
    return domain, uuid, name

@csrf_exempt
def save_custom_client(request):
    file = request.FILES.get('file')
    myuuid = request.POST.get('uuid')
    if file is None or not _safe_parts(myuuid, file.name):
        return HttpResponseForbidden("Invalid filename")
    sent = request.META.get('HTTP_AUTHORIZATION', '')
    if not sent.startswith('Bearer ') or not hmac.compare_digest(sent[7:].strip(), build_token(myuuid)):
        return HttpResponseForbidden("Invalid token")
    if file.size > MAX_CLIENT_BYTES:
        return HttpResponseForbidden("File too large")
    file_save_path = "exe/%s/%s" % (myuuid, file.name)
    Path("exe/%s" % myuuid).mkdir(parents=True, exist_ok=True)
    with open(file_save_path, "wb+") as f:
        for chunk in file.chunks():
            f.write(chunk)

    return HttpResponse("File saved successfully!")

@csrf_exempt
def cleanup_secrets(request):
    # Pass the UUID as a query param or in JSON body
    data = json.loads(request.body)
    my_uuid = data.get('uuid')

    # uuid inteiro e valido: antes bastava um pedaco ("-") para apagar o pacote de todos os builds em andamento
    if not my_uuid or not _UUID_RE.match(str(my_uuid)):
        return HttpResponse("Missing UUID", status=400)

    file_path = os.path.join('temp_zips', f"secrets_{my_uuid}.zip")
    try:
        os.remove(file_path)
        print(f"Successfully deleted {file_path}")
    except OSError as e:
        print(f"Error deleting file: {e}")

    return HttpResponse("Cleanup successful", status=200)

def get_zip(request):
    filename = request.GET.get('filename', '')
    if not _ZIP_RE.match(filename):
        return HttpResponseForbidden("Invalid filename")
    base_dir = os.path.abspath('temp_zips')
    file_path = os.path.abspath(os.path.join(base_dir, filename))
    if not file_path.startswith(base_dir + os.sep):
        return HttpResponseForbidden("Invalid filename")
    try:
        return FileResponse(open(file_path, 'rb'), as_attachment=True, filename=filename,
                            content_type='application/zip')
    except OSError:
        raise Http404('Build package not found')


def branding_view(request):
    """Tela protegida pelo Cloudflare Access para manter as imagens padrão do gerador."""
    if request.method == 'POST':
        kind = (request.POST.get('asset') or '').strip()
        action = (request.POST.get('action') or 'upload').strip()
        if kind not in branding.ASSETS:
            return HttpResponseForbidden('Tipo de imagem inválido.')
        try:
            if action == 'reset':
                path = branding.managed_path(kind)
                if path and path.is_file():
                    path.unlink()
                message = 'Imagem restaurada para o padrão do gerador.'
            elif action == 'upload':
                branding.save_upload(kind, request.FILES.get('image'))
                message = 'Imagem atualizada. Ela será usada nas próximas gerações.'
            else:
                return HttpResponseForbidden('Ação inválida.')
        except ValueError as exc:
            return render(request, 'branding.html', {
                'assets': _branding_rows(), 'product_version': nextec.product_version(), 'error': str(exc),
            }, status=400)
        except OSError:
            return render(request, 'branding.html', {
                'assets': _branding_rows(), 'product_version': nextec.product_version(),
                'error': 'Não foi possível salvar no armazenamento persistente do gerador.',
            }, status=500)
        return render(request, 'branding.html', {
            'assets': _branding_rows(), 'product_version': nextec.product_version(), 'message': message,
        })
    return render(request, 'branding.html', {
        'assets': _branding_rows(), 'product_version': nextec.product_version(),
    })


def _branding_rows():
    rows = branding.list_assets()
    for row in rows:
        row['url'] = f'../../get_artwork/{row["key"]}'
    return rows


def get_artwork(request, asset):
    """Serve only the named, validated Nextec preview assets."""
    if asset == 'favicon':
        path = Path(__file__).resolve().parent.parent / 'nextec' / 'branding' / 'icon.png'
    else:
        path = branding.get_path(asset)
    if not path or not path.is_file() or path.is_symlink():
        raise Http404('Artwork not found')
    content_type = 'image/bmp' if path.suffix.lower() == '.bmp' else 'image/png'
    return FileResponse(open(path, 'rb'), content_type=content_type)


