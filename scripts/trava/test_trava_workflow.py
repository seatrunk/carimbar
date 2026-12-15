import unittest
from pathlib import Path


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


if __name__ == "__main__":
    unittest.main()
