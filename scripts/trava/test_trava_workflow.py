import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import comum
import mutantes


MOTIVO_MIGRADO = "motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga"
MUTANTE_MIGRADO = (
    "crates/carimbar/src/emissor.rs:999:17: delete match arm "
    "EstadoOperacao::Enviada | EstadoOperacao::Desconhecida in Emissor<'a>::confirmar_nfse"
)


def validar_exclusao_migrada(config, emissor):
    erros = []
    if "682:17" in config:
        erros.append("exclusão antiga por número de linha ainda está no arquivo")
    funcoes = comum.analisar_arquivo_rust(emissor, "crates/carimbar/src/emissor.rs")
    funcao_existe = any(f.nome == "confirmar_nfse" for f in funcoes)
    tem_entrada = "confirmar_nfse" in config
    if funcao_existe and not tem_entrada:
        erros.append("exclusão migrada ausente com a função ainda existente")
    if tem_entrada:
        if MOTIVO_MIGRADO not in config:
            erros.append("motivo da exclusão migrada ausente ou alterado")
        validacao = mutantes.validar_config_mutantes(config, [MUTANTE_MIGRADO])
        erros.extend(validacao.erros)
        erros.extend(validacao.avisos)
    return erros


class TestTravaWorkflow(unittest.TestCase):
    def setUp(self):
        self.raiz = Path(__file__).resolve().parents[2]
        self.texto = (self.raiz / ".github" / "workflows" / "trava.yml").read_text(encoding="utf-8")

    def bloco_job(self, nome):
        padrao = rf"(?ms)^  {re.escape(nome)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:|\Z)"
        m = re.search(padrao, self.texto)
        self.assertIsNotNone(m, nome)
        return m.group(0)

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

    def test_base_usa_primeiro_pai_do_merge_commit_em_todos_os_jobs(self):
        self.assertNotIn("pull_request.base.sha", self.texto)
        for nome in ("prova-de-vermelho", "mutantes-baseline", "mutantes-shard", "mutantes"):
            bloco = self.bloco_job(nome)
            self.assertIn(
                'echo "sha=$(git rev-parse HEAD^1)" >> "$GITHUB_OUTPUT"',
                bloco,
                nome,
            )
            self.assertIn("BASE_SHA: ${{ steps.base.outputs.sha }}", bloco, nome)
            self.assertIn('--base "$BASE_SHA"', bloco, nome)
            self.assertNotIn("rev-parse HEAD\n", bloco, nome)
            self.assertNotIn("BASE_SHA: ${{ github.sha }}", bloco, nome)

    def test_edicao_fora_das_secoes_nao_dispara_nem_cancela(self):
        self.assertRegex(
            self.texto,
            r"(?m)^  pull_request:\n    types: \[[^\]]*\bedited\b[^\]]*\]",
        )
        self.assertIn("scripts/trava/evento.py", self.texto)
        for nome in ("prova-de-vermelho", "mutantes-baseline", "mutantes-shard", "mutantes"):
            bloco = self.bloco_job(nome)
            self.assertIn("needs.evento.outputs.relevante == 'true'", bloco, nome)
            m = re.search(r"(?m)^    name: (.+)$", bloco)
            self.assertIsNotNone(m, nome)
            expressao = m.group(1)
            self.assertIn("github.event.action == 'edited'", expressao, nome)
            self.assertIn("needs.evento.outputs.relevante != 'true'", expressao, nome)
            self.assertIn(f"'{nome} (edição irrelevante)'", expressao, nome)
            self.assertIn(f"|| '{nome}'", expressao, nome)
        self.assertIn("needs: [evento]", self.texto)
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' && github.event.action != 'edited' }}",
            self.texto,
        )
        self.assertIn(
            "trava-${{ github.ref }}-${{ github.event.action == 'edited' && github.run_id || 'principal' }}",
            self.texto,
        )

    def test_exclusao_migrada_por_nome_de_funcao_com_mesmo_motivo(self):
        config = (self.raiz / ".cargo" / "mutants.toml").read_text(encoding="utf-8")
        emissor = (self.raiz / "crates" / "carimbar" / "src" / "emissor.rs").read_text(
            encoding="utf-8"
        )
        self.assertEqual(validar_exclusao_migrada(config, emissor), [])

    def test_exclusao_migrada_remove_permitido_quando_funcao_sumiu(self):
        sem_funcao = "pub struct Emissor;\nimpl Emissor { pub fn outra(&mut self) {} }\n"
        self.assertEqual(
            validar_exclusao_migrada("exclude_re = []\n", sem_funcao),
            [],
        )
        self.assertTrue(
            validar_exclusao_migrada("exclude_re = []\n", "pub fn confirmar_nfse() {}\n")
        )
        linha_entrada = (
            "  # motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga\n"
            "  \"^crates/carimbar/src/emissor[.]rs:.*: delete match arm "
            "EstadoOperacao::Enviada [|] EstadoOperacao::Desconhecida in "
            "Emissor<'a>::confirmar_nfse$\",\n"
        )
        entrada = "exclude_re = [\n" + linha_entrada + "]\n"
        duplicada = "exclude_re = [\n" + linha_entrada + linha_entrada + "]\n"
        with_funcao = "pub fn confirmar_nfse() {}\n"
        erros = validar_exclusao_migrada(duplicada, with_funcao)
        self.assertTrue(any("duplicada" in erro for erro in erros), erros)
        sem_motivo = entrada.replace(
            "  # motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga\n",
            "",
        )
        erros_sem_motivo = validar_exclusao_migrada(sem_motivo, with_funcao)
        self.assertTrue(erros_sem_motivo)


if __name__ == "__main__":
    unittest.main()
