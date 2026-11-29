"""Token do GitHub cadastrado no painel (Gerar cliente > Acesso ao GitHub: App do GitHub ou token pessoal): o gerador busca a cada geracao e, sem token
no painel, usa GHBEARER da stack. Regressao do caso em que um token vencido na stack parava o gerador e so o Portainer
resolvia. O token nunca aparece em log, resposta ou banco."""
import io
import json
import os
import tempfile
import threading
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch

from django.test import TestCase, override_settings

from . import nextec
from .github_errors import explain_response
from .models import GithubRun
from .views import generate_custom_client

STACK = 'ghp_' + 'S' * 36
PAINEL = 'github_pat_11PAINEL0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWX'


@override_settings(GHBEARER=STACK, GHUSER='u', ZIP_PASSWORD='test-only-zip', SH_SECRET='outra-forte', GENURL='https://generator.example')
class TokenDoPainelTests(TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        self.addCleanup(self.cleanup)
        nextec._token_cache.update(at=0.0, token='')
        nextec._fetch_cache.update(at=0.0, key='', ok=False)

    def cleanup(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def fake_panel(self, status=200, token=PAINEL):
        seen = []
        state = {'status': status, 'token': token}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get('X-Nextec-Gen-Secret')))
                if self.path != '/api/nextec/gen/github-token':
                    code, body = 404, {'error': 'x'}
                elif self.headers.get('X-Nextec-Gen-Secret') != 'outra-forte':
                    code, body = 401, {'error': 'gen_secret_invalid'}
                elif state['status'] == 200:
                    code, body = 200, {'github_token': state['token']}
                else:
                    code, body = state['status'], {'error': 'not_configured'}
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return seen, state, 'http://127.0.0.1:%d' % server.server_address[1]

    def env(self, url=''):
        return patch.dict(os.environ, {'NX_SERVER_HOST': 'remoto.nex.tec.br', 'NX_KEY': 'CHAVEPUBLICA=', 'NX_KEY_FILE': '',
                                       'NX_API_SERVER': 'https://painel-remoto.nex.tec.br', 'NX_ENROLL_KEY': '',
                                       'NX_PANEL_INTERNAL_URL': url})

    def generate(self):
        response = Mock(status_code=200)
        response.json.return_value = {'workflow_run_id': 321, 'html_url': 'https://github.com/test/actions/runs/321'}
        out, err = io.StringIO(), io.StringIO()
        with patch('rdgenerator.views.requests.post', return_value=response) as post, redirect_stdout(out), redirect_stderr(err):
            result = generate_custom_client({'exename': 'Cliente', 'appname': 'Nextec-Connect'}, 'https://generator.example')
        return result, post, out.getvalue() + err.getvalue()

    def auth(self, post):
        return post.call_args.kwargs['headers']['Authorization']

    def test_geracao_usa_o_token_do_painel_sem_vazar(self):
        seen, _, url = self.fake_panel()
        with self.env(url):
            result, post, output = self.generate()
        self.assertTrue(result['success'], result)
        self.assertEqual(self.auth(post), 'Bearer ' + PAINEL)
        self.assertIn(('/api/nextec/gen/github-token', 'outra-forte'), seen)
        for texto in (json.dumps(result), output):
            self.assertNotIn(PAINEL, texto)
            self.assertNotIn(STACK, texto)
        self.assertFalse(GithubRun.objects.filter(submission_error__icontains='github_pat_').exists())

    def test_token_trocado_no_painel_vale_na_proxima_geracao(self):
        _, state, url = self.fake_panel()
        with self.env(url):
            self.generate()
            novo = 'ghp_' + 'N' * 36
            state['token'] = novo
            _, post, _ = self.generate()
        self.assertEqual(self.auth(post), 'Bearer ' + novo, 'iniciar uma geração não pode usar cache')

    def test_sem_token_no_painel_usa_o_da_stack(self):
        _, _, url = self.fake_panel(status=404)
        with self.env(url):
            result, post, output = self.generate()
        self.assertTrue(result['success'], result)
        self.assertEqual(self.auth(post), 'Bearer ' + STACK)
        self.assertNotIn('busca do token do GitHub', output, '404 é normal: não há token no painel')

    def test_painel_fora_do_ar_ou_resposta_invalida_usa_o_da_stack(self):
        with self.env('http://127.0.0.1:9'):
            _, post, output = self.generate()
        self.assertEqual(self.auth(post), 'Bearer ' + STACK)
        self.assertNotIn(STACK, output)
        _, _, url = self.fake_panel(token='Bearer qualquer-coisa')
        with self.env(url):
            _, post, _ = self.generate()
        self.assertEqual(self.auth(post), 'Bearer ' + STACK, 'formato inválido vindo do painel é ignorado')

    def test_segredo_padrao_nao_consulta_o_painel(self):
        seen, _, url = self.fake_panel()
        with self.env(url), override_settings(SH_SECRET='secret'):
            self.assertEqual(nextec.github_token(), STACK)
        self.assertEqual(seen, [])

    def test_sem_token_em_lugar_nenhum_aponta_o_painel(self):
        with self.env(''), override_settings(GHBEARER=''):
            problems = nextec.config_problems()
        self.assertTrue(any('Gerar cliente > Acesso ao GitHub' in p for p in problems), problems)
        _, _, url = self.fake_panel()
        nextec._token_cache.update(at=0.0, token='')
        with self.env(url), override_settings(GHBEARER=''):
            self.assertFalse(any('Token do GitHub' in p for p in nextec.config_problems()), 'token só no painel basta')

    def test_erro_401_ensina_a_trocar_no_painel(self):
        response = Mock(status_code=401)
        response.json.return_value = {'message': 'Bad credentials'}
        info = explain_response(response)
        texto = json.dumps(info, ensure_ascii=False)
        self.assertIn('Gerar cliente', texto)
        self.assertIn('Acesso ao GitHub', texto)
        self.assertNotIn('GHBEARER', texto)

    def test_aceita_o_token_de_1_hora_do_app_do_github(self):
        app = 'ghs_' + 'A1b2' * 9
        _, _, url = self.fake_panel(token=app)
        with self.env(url):
            _, post, output = self.generate()
        self.assertEqual(self.auth(post), 'Bearer ' + app)
        self.assertNotIn(app, output)
