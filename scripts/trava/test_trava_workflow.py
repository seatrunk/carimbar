import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutantes


class TestTravaWorkflow(unittest.TestCase):
    def setUp(self):
        raiz = Path(__file__).resolve().parents[2]
        self.texto = (raiz / ".github" / "workflows" / "trava.yml").read_text(encoding="utf-8")

    def test_apt_get_update_tolerado_nos_tres_jobs_com_dependencias(self):
        self.assertGreaterEqual(self.texto.count("sudo apt-get update ||"), 3)
        self.assertNotIn(
            "run: sudo apt-get update && sudo apt-get install",
            self.texto,
        )

    def test_artefato_do_shard_sobrescreve_attempt_anterior(self):
        bloco = self.texto.split("Publica resultado do shard", 1)[1].split("- name:", 1)[0]
        self.assertIn("overwrite: true", bloco)
        self.assertIn("mutantes-shard-${{ matrix.shard }}", bloco)

    def test_shard_usa_comando_com_repeticao_em_exit_4(self):
        self.assertIn("mutantes.py rodar-shard", self.texto)
        self.assertNotIn("timeout \"$TETO_MUTANTES\" cargo mutants", self.texto)

    def test_base_usa_primeiro_pai_do_merge_commit(self):
        self.assertNotIn("pull_request.base.sha", self.texto)
        self.assertGreaterEqual(self.texto.count("git rev-parse HEAD^1"), 3)
        self.assertIn("BASE_SHA: ${{ steps.base.outputs.sha }}", self.texto)

    def test_edicao_fora_das_secoes_nao_dispara_nem_cancela(self):
        self.assertIn("scripts/trava/evento.py", self.texto)
        self.assertGreaterEqual(self.texto.count("needs.evento.outputs.relevante == 'true'"), 3)
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' && github.event.action != 'edited' }}",
            self.texto,
        )
        self.assertIn(
            "trava-${{ github.ref }}-${{ github.event.action == 'edited' && github.run_id || 'principal' }}",
            self.texto,
        )
        self.assertIn("needs: [evento]", self.texto)

    def test_exclusao_migrada_por_nome_de_funcao_com_mesmo_motivo(self):
        raiz = Path(__file__).resolve().parents[2]
        config = (raiz / ".cargo" / "mutants.toml").read_text(encoding="utf-8")
        self.assertNotIn("682:17", config)
        self.assertIn("confirmar_nfse", config)
        self.assertIn(
            "motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga",
            config,
        )
        mutante_outra_linha = (
            "crates/carimbar/src/emissor.rs:999:17: delete match arm "
            "EstadoOperacao::Enviada | EstadoOperacao::Desconhecida in Emissor<'a>::confirmar_nfse"
        )
        validacao = mutantes.validar_config_mutantes(config, [mutante_outra_linha])
        self.assertEqual(validacao.erros, [])
        self.assertEqual(validacao.avisos, [])


if __name__ == "__main__":
    unittest.main()
