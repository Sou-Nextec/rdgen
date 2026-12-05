"""Item parado há mais de 12 h aparece como falha no catálogo (regressão do painel preso em "Gerando").

Antes: o servidor já contava o build parado como falha e permitia excluir, mas devolvia o status bruto
'in_progress'. O painel mostrava "Gerando" para sempre, não contava o item em "Limpar falhas" e escondia
o botão Excluir. Caso real: token do GitHub vencido, a consulta do andamento falhava e o status nunca mudava.
"""
import json
import os
import tempfile
from datetime import timedelta
from unittest.mock import patch

from django.test import Client, TestCase
from django.utils import timezone

from .models import GithubRun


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

    def _run(self, uuid, horas_atras):
        run = GithubRun.objects.create(uuid=uuid, status='in_progress', filename='Cliente', platform='windows',
                                       github_run_id=1)
        GithubRun.objects.filter(pk=run.pk).update(created_at=timezone.now() - timedelta(hours=horas_atras))
        return run

    def _lista(self):
        response = self.client.get('/nextec/geracoes/', **self.headers)
        self.assertEqual(response.status_code, 200)
        return {item['uuid']: item for item in response.json()['results']}

    def test_parado_ha_mais_de_12h_sai_como_falha_e_excluivel(self):
        self._run(self.PARADO, horas_atras=29 * 24)
        item = self._lista()[self.PARADO]
        self.assertIn(item['status'], self.FALHA_NO_PAINEL)
        self.assertTrue(item['deletable'])

    def test_em_andamento_recente_continua_gerando(self):
        self._run(self.RECENTE, horas_atras=1)
        item = self._lista()[self.RECENTE]
        self.assertEqual(item['status'], 'in_progress')
        self.assertFalse(item['deletable'])

    def test_detalhe_com_github_sem_resposta_tambem_marca_falha(self):
        # Token vencido: a consulta ao GitHub não atualiza e devolve o status antigo do banco.
        self._run(self.PARADO, horas_atras=13)
        with patch('rdgenerator.catalog._get_run_status', return_value={'found': True, 'status': 'in_progress'}):
            response = self.client.get(f'/nextec/geracoes/{self.PARADO}/', **self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertIn(response.json()['status'], self.FALHA_NO_PAINEL)

    def test_parado_entra_na_limpeza_de_falhas(self):
        self._run(self.PARADO, horas_atras=13)
        self._run(self.RECENTE, horas_atras=1)
        response = self.client.post('/nextec/geracoes/excluir/', data=json.dumps({'scope': 'failed'}),
                                    content_type='application/json', **self.headers)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(GithubRun.objects.filter(uuid=self.PARADO).exists())
        self.assertTrue(GithubRun.objects.filter(uuid=self.RECENTE).exists())