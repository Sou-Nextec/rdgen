"""Build que não vai mais terminar sai como falha em todo lugar (regressão do painel preso em "Gerando").

Antes: o servidor já contava o build parado como falha e permitia excluir, mas devolvia o status bruto
'in_progress'. O painel mostrava "Gerando" para sempre, não contava o item em "Limpar falhas" e escondia
o botão Excluir; /api/status e a tela de status seguiam "em andamento" e a página de espera nunca parava.
Caso real: token do GitHub vencido, a consulta do andamento falhava e o status nunca mudava.
"""
import json
import os
import re
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import requests
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from .models import GithubRun
from .views import _FAILED_STATUS, STALE_AFTER

SEM_GITHUB = patch('rdgenerator.views.requests.get', side_effect=requests.ConnectionError('token vencido'))


@override_settings(GHBEARER='test', GHUSER='test', REPONAME='rdgen')
class ItemParadoTests(TestCase):
    EMAIL = 'HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'
    PARADO = 'dddddddd-4444-4444-4444-444444444444'
    RECENTE = 'eeeeeeee-5555-5555-5555-555555555555'
    # Status de falha que o painel reconhece (rustdesk-api-web, src/nextec/generation-catalog.mjs, FAILED_STATUS).
    FALHA_NO_PAINEL = {'failure', 'submission_failed', 'cancelled', 'timed_out', 'skipped', 'action_required',
                       'submission_unknown', 'incomplete'}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_cwd = os.getcwd()
        os.chdir(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(os.chdir, self.old_cwd)
        self.client = Client()
        self.headers = {self.EMAIL: 'operador@nex.tec.br', 'HTTP_X_NEXTEC_ACAO': 'excluir'}

    def _run(self, uuid, idade, status='in_progress', **campos):
        campos.setdefault('filename', 'Cliente')
        campos.setdefault('platform', 'windows')
        campos.setdefault('github_run_id', 1)
        run = GithubRun.objects.create(uuid=uuid, status=status, **campos)
        criado = None if idade is None else timezone.now() - idade
        GithubRun.objects.filter(pk=run.pk).update(created_at=criado)
        return run

    def _lista(self):
        response = self.client.get('/nextec/geracoes/', **self.headers)
        self.assertEqual(response.status_code, 200)
        return {item['uuid']: item for item in response.json()['results']}

    # Lista do painel

    def test_parado_ha_mais_de_12h_sai_como_falha_e_excluivel(self):
        self._run(self.PARADO, timedelta(days=29))
        item = self._lista()[self.PARADO]
        self.assertEqual(item['status'], 'timed_out')
        self.assertTrue(item['deletable'])
        self.assertEqual(item['delete_blocked_reason'], '')

    def test_fronteira_de_12h(self):
        self._run(self.RECENTE, STALE_AFTER - timedelta(minutes=1))
        self._run(self.PARADO, STALE_AFTER + timedelta(minutes=1))
        lista = self._lista()
        self.assertEqual(lista[self.RECENTE]['status'], 'in_progress')
        self.assertFalse(lista[self.RECENTE]['deletable'])
        self.assertEqual(lista[self.PARADO]['status'], 'timed_out')

    def test_em_andamento_recente_continua_gerando(self):
        self._run(self.RECENTE, timedelta(hours=1))
        item = self._lista()[self.RECENTE]
        self.assertEqual(item['status'], 'in_progress')
        self.assertFalse(item['deletable'])

    def test_sem_data_de_criacao_conta_como_parado(self):
        self._run(self.PARADO, None)
        item = self._lista()[self.PARADO]
        self.assertEqual(item['status'], 'timed_out')
        self.assertTrue(item['deletable'])

    def test_erro_de_envio_recente_sai_como_falha_de_envio(self):
        self._run(self.RECENTE, timedelta(minutes=5), submission_error='falha ao enviar')
        item = self._lista()[self.RECENTE]
        self.assertEqual(item['status'], 'submission_failed')
        self.assertIn(item['status'], self.FALHA_NO_PAINEL)
        self.assertTrue(item['deletable'])

    def test_status_final_antigo_so_muda_se_faltar_instalador(self):
        antigo = timedelta(days=3)
        casos = {'aaaaaaaa-0000-0000-0000-000000000001': ('failure', 'failure'),
                 'aaaaaaaa-0000-0000-0000-000000000002': ('cancelled', 'cancelled'),
                 'aaaaaaaa-0000-0000-0000-000000000003': ('submission_unknown', 'submission_unknown'),
                 'aaaaaaaa-0000-0000-0000-000000000004': ('success', 'incomplete')}
        for uuid, (gravado, _) in casos.items():
            self._run(uuid, antigo, status=gravado)
        completo = 'aaaaaaaa-0000-0000-0000-000000000005'
        self._run(completo, antigo, status='success')
        pasta = Path('exe') / completo
        pasta.mkdir(parents=True)
        for ext in ('.exe', '.msi'):
            (pasta / ('Cliente' + ext)).write_bytes(b'x')
        lista = self._lista()
        for uuid, (_, esperado) in casos.items():
            self.assertEqual(lista[uuid]['status'], esperado, uuid)
        self.assertEqual(lista[completo]['status'], 'success')

    def _instalador(self, uuid, *extensoes):
        pasta = Path('exe') / uuid
        pasta.mkdir(parents=True)
        for ext in extensoes:
            (pasta / ('Cliente' + ext)).write_bytes(b'x')

    def test_parado_com_instalador_recebido_aparece_pronto_e_nao_e_limpo(self):
        # Ninguém consultou o GitHub depois do fim do build: o banco segue in_progress, mas o instalador chegou.
        self._run(self.PARADO, timedelta(days=2))
        self._instalador(self.PARADO, '.exe', '.msi')
        self.assertEqual(self._lista()[self.PARADO]['status'], 'success')
        response = self.client.post('/nextec/geracoes/excluir/', data=json.dumps({'scope': 'failed'}),
                                    content_type='application/json', **self.headers)
        self.assertEqual(response.json()['deleted'], [])
        self.assertTrue(GithubRun.objects.filter(uuid=self.PARADO).exists())
        with SEM_GITHUB:
            tela = self.client.get('/check_for_file', {'uuid': self.PARADO})
        self.assertTemplateUsed(tela, 'generated.html')

    @override_settings(SH_SECRET='segredo-interno-de-teste')
    def test_parado_com_instalador_pode_ir_para_atualizacoes(self):
        # O painel mostra pronto; a exportação para Atualizações tem de aceitar o mesmo item.
        auth = {'HTTP_AUTHORIZATION': 'Bearer segredo-interno-de-teste'}
        self._run(self.PARADO, timedelta(days=2))
        self._instalador(self.PARADO, '.exe', '.msi')
        self._run(self.RECENTE, timedelta(days=2))
        self.assertEqual(self.client.get('/api/artifact', {'uuid': self.PARADO}, **auth).status_code, 200)
        self.assertEqual(self.client.get('/api/artifact', {'uuid': self.RECENTE}, **auth).status_code, 409)

    def test_parado_em_linux_com_instalador_aparece_pronto(self):
        self._run(self.PARADO, timedelta(days=2), platform='linux')
        self._instalador(self.PARADO, '.deb')
        self.assertEqual(self._lista()[self.PARADO]['status'], 'success')

    def test_sucesso_sem_instalador_sai_incompleto(self):
        self._run(self.PARADO, timedelta(hours=1), status='success', platform='linux')
        self._run(self.RECENTE, timedelta(hours=1), status='success', filename='')
        lista = self._lista()
        self.assertEqual(lista[self.PARADO]['status'], 'incomplete')
        self.assertEqual(lista[self.RECENTE]['status'], 'incomplete')

    def test_parado_com_instalador_pela_metade_sai_incompleto(self):
        self._run(self.PARADO, timedelta(days=2))
        self._instalador(self.PARADO, '.exe')
        item = self._lista()[self.PARADO]
        self.assertEqual(item['status'], 'incomplete')
        self.assertEqual(item['missing_files'], ['Cliente.msi'])

    # Detalhe, API e tela de status passam pelo caminho real: a consulta ao GitHub falha (token vencido).

    def test_detalhe_com_github_sem_resposta_marca_falha_e_progresso_interrompido(self):
        self._run(self.PARADO, timedelta(hours=13))
        with SEM_GITHUB:
            response = self.client.get(f'/nextec/geracoes/{self.PARADO}/', **self.headers)
        self.assertEqual(response.status_code, 200)
        dados = response.json()
        self.assertEqual(dados['status'], 'timed_out')
        self.assertEqual(dados['progress']['stage'], 'Geração interrompida')

    def test_detalhe_usa_conclusao_do_github_quando_responde(self):
        self._run(self.PARADO, timedelta(hours=13))

        class Resposta:
            status_code = 200

            @staticmethod
            def json():
                return {'status': 'completed', 'conclusion': 'failure', 'jobs': []}

        with patch('rdgenerator.views.requests.get', return_value=Resposta()):
            response = self.client.get(f'/nextec/geracoes/{self.PARADO}/', **self.headers)
        self.assertEqual(response.json()['status'], 'failure')

    def test_parado_com_github_dizendo_em_andamento_mostra_interrompida(self):
        self._run(self.PARADO, timedelta(hours=13))

        class Resposta:
            status_code = 200

            @staticmethod
            def json():
                return {'status': 'in_progress',
                        'jobs': [{'name': 'Build', 'steps': [{'name': 'Compilar', 'status': 'in_progress'}]}]}

        with patch('rdgenerator.views.requests.get', return_value=Resposta()):
            dados = self.client.get('/api/status', {'uuid': self.PARADO}).json()
        self.assertEqual(dados['status'], 'timed_out')
        self.assertEqual(dados['progress']['stage'], 'Geração interrompida')

    def test_recem_criado_sem_identificador_espera_sem_link_nem_github(self):
        # Entre o registro e o envio ao GitHub ainda não há run id: continua esperando, sem link quebrado.
        self._run(self.RECENTE, timedelta(seconds=5), github_run_id=None)
        with patch('rdgenerator.views.requests.get') as get:
            tela = self.client.get('/check_for_file', {'uuid': self.RECENTE})
        get.assert_not_called()
        self.assertTemplateUsed(tela, 'waiting.html')
        self.assertNotIn('class="log-container"', tela.content.decode())

    def test_api_status_para_de_dizer_em_andamento(self):
        self._run(self.PARADO, timedelta(hours=13))
        with SEM_GITHUB:
            response = self.client.get('/api/status', {'uuid': self.PARADO})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['status'], 'timed_out')

    def test_tela_de_status_mostra_falha_e_nao_espera(self):
        self._run(self.PARADO, timedelta(hours=13))
        with SEM_GITHUB:
            response = self.client.get('/check_for_file', {'uuid': self.PARADO})
        self.assertTemplateUsed(response, 'failure.html')
        self.assertTemplateNotUsed(response, 'waiting.html')

    def test_tela_de_status_recente_continua_esperando(self):
        self._run(self.RECENTE, timedelta(hours=1))
        with SEM_GITHUB:
            response = self.client.get('/check_for_file', {'uuid': self.RECENTE})
        self.assertTemplateUsed(response, 'waiting.html')

    def test_envio_sem_identificador_mostra_falha_sem_consultar_o_github(self):
        # O envio grava submission_unknown (ou erro de envio) sem github_run_id: a tela não pode esperar para sempre.
        for uuid, status in (('bbbbbbbb-0000-0000-0000-000000000001', 'submission_unknown'),
                             ('bbbbbbbb-0000-0000-0000-000000000002', 'in_progress')):
            GithubRun.objects.create(uuid=uuid, status=status, filename='Cliente', platform='windows',
                                     submission_error='O GitHub não respondeu.')
            with patch('rdgenerator.views.requests.get') as get:
                api = self.client.get('/api/status', {'uuid': uuid}).json()
                tela = self.client.get('/check_for_file', {'uuid': uuid})
            get.assert_not_called()
            self.assertIn(api['status'], ('submission_unknown', 'submission_failed'))
            self.assertEqual(api['log_url'], '')
            self.assertNotIn('runs/None', tela.content.decode())
            self.assertEqual(api['progress']['stage'], 'Geração interrompida')
            self.assertTemplateUsed(tela, 'failure.html')

    def test_pagina_de_espera_para_em_todo_status_de_falha(self):
        html = (Path(__file__).parent / 'templates' / 'waiting.html').read_text(encoding='utf-8')
        conjunto = re.search(r"const terminal = new Set\(\[([^\]]*)\]\)", html).group(1)
        terminais = set(re.findall(r"'([a-z_]+)'", conjunto))
        self.assertLessEqual(set(_FAILED_STATUS) | {'success', 'incomplete'}, terminais)

    # Limpar falhas

    def test_parado_entra_na_limpeza_de_falhas(self):
        self._run(self.PARADO, timedelta(hours=13))
        self._run(self.RECENTE, timedelta(hours=1))
        response = self.client.post('/nextec/geracoes/excluir/', data=json.dumps({'scope': 'failed'}),
                                    content_type='application/json', **self.headers)
        self.assertEqual(response.status_code, 200, response.content)
        dados = response.json()
        self.assertEqual(dados['deleted'], [self.PARADO])
        self.assertEqual(dados['blocked'], [])
        self.assertFalse(GithubRun.objects.filter(uuid=self.PARADO).exists())
        self.assertTrue(GithubRun.objects.filter(uuid=self.RECENTE).exists())
