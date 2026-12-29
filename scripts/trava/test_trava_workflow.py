import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import comum
import mutantes
from util_teste import criar_repo, escrever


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
    confirmar = [f for f in funcoes if f.nome == "confirmar_nfse"]
    braco_existe = any(
        re.search(
            r"EstadoOperacao::Enviada\s*\|\s*EstadoOperacao::Desconhecida\s*=>",
            emissor[f.inicio : f.fim],
        )
        for f in confirmar
    )
    tem_entrada = "confirmar_nfse" in config
    if braco_existe and not tem_entrada:
        erros.append("exclusão migrada ausente com o braço ainda existente")
    if not braco_existe and tem_entrada:
        erros.append("exclusão obsoleta mantida sem braço correspondente em confirmar_nfse")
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

    def rodar_evento(self, evento):
        with tempfile.TemporaryDirectory() as tmp:
            caminho_evento = os.path.join(tmp, "evento.json")
            caminho_saida = os.path.join(tmp, "saida.txt")
            with open(caminho_evento, "w", encoding="utf-8") as arquivo:
                json.dump(evento, arquivo)
            ambiente = os.environ.copy()
            ambiente["GITHUB_EVENT_PATH"] = caminho_evento
            ambiente["GITHUB_OUTPUT"] = caminho_saida
            subprocess.run(
                [sys.executable, str(self.raiz / "scripts" / "trava" / "evento.py")],
                check=True,
                env=ambiente,
                capture_output=True,
                text=True,
            )
            with open(caminho_saida, "r", encoding="utf-8") as arquivo:
                return arquivo.read().strip()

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

    def test_edicao_de_titulo_preserva_pendente_e_falha_e_reavalia_relevante(self):
        corpo = "## O quê\n\nSem vermelho: refatoracao\n"
        titulo = {
            "action": "edited",
            "changes": {"title": {"from": "Antigo"}},
            "pull_request": {"title": "Novo", "body": corpo},
        }
        self.assertEqual(self.rodar_evento(titulo), "relevante=false")
        self.assertIn(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' && github.event.action != 'edited' }}",
            self.texto,
        )
        for nome in ("prova-de-vermelho", "mutantes-baseline", "mutantes-shard", "mutantes"):
            bloco = self.bloco_job(nome)
            self.assertIn("needs.evento.outputs.relevante == 'true'", bloco, nome)
            m = re.search(r"(?m)^    name: \$\{\{ (.+) \}\}$", bloco)
            self.assertIsNotNone(m, nome)
            expressao = m.group(1)
            self.assertIn("github.event.action == 'edited'", expressao, nome)
            self.assertIn("needs.evento.outputs.relevante != 'true'", expressao, nome)
            self.assertIn(f"'{nome} (edição irrelevante)'", expressao, nome)
            self.assertNotEqual(f"{nome} (edição irrelevante)", nome)

        relevante = {
            "action": "edited",
            "changes": {"body": {"from": corpo}},
            "pull_request": {"body": "## O quê\n\nSem vermelho: outro motivo\n"},
        }
        self.assertEqual(self.rodar_evento(relevante), "relevante=true")
        removida = {
            "action": "edited",
            "changes": {"body": {"from": corpo}},
            "pull_request": {"body": "## O quê\n"},
        }
        self.assertEqual(self.rodar_evento(removida), "relevante=true")
        base_alterada = {
            "action": "edited",
            "changes": {"base": {"ref": "main", "sha": "outro"}},
            "pull_request": {"body": corpo},
        }
        self.assertEqual(self.rodar_evento(base_alterada), "relevante=true")

    def test_agregador_reprova_shard_ausente(self):
        with tempfile.TemporaryDirectory() as repo:
            sha = criar_repo(repo, {"README.md": "x\n"})
            artefatos = os.path.join(repo, "artefatos")
            os.makedirs(artefatos)
            for shard in range(1, 8):
                escrever(
                    repo,
                    f"artefatos/mutantes-shard-{shard}.json",
                    json.dumps(
                        {
                            "shard": shard,
                            "status": "ok",
                            "passou": True,
                            "mensagem": "ok",
                            "missed": [],
                        }
                    ),
                )
            ok, linhas = mutantes.consolidar(
                repo, sha, artefatos, "success", [], ""
            )
            self.assertFalse(ok)
            self.assertIn("shard 8/8: sem resultado", "\n".join(linhas))

    def test_matriz_mutantes_shard_tem_8_partes_e_dirigido_4(self):
        self.assertEqual(mutantes.TOTAL_SHARDS, 8)

        def matriz(nome):
            bloco = self.bloco_job(nome)
            m = re.search(r"(?m)^\s+shard:\s*\[([^\]]*)\]", bloco)
            self.assertIsNotNone(m, nome)
            return [int(valor.strip()) for valor in m.group(1).split(",") if valor.strip()]

        self.assertEqual(
            matriz("mutantes-shard"),
            list(range(1, mutantes.TOTAL_SHARDS + 1)),
        )
        self.assertEqual(matriz("mutantes-dirigido-shard"), [1, 2, 3, 4])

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
        sem_braco = "pub fn confirmar_nfse() { let _ = EstadoOperacao::Preparada; }\n"
        self.assertEqual(
            validar_exclusao_migrada("exclude_re = []\n", sem_braco),
            [],
        )
        com_braco = (
            "pub fn confirmar_nfse(e: EstadoOperacao) {\n"
            "    match e { EstadoOperacao::Enviada | EstadoOperacao::Desconhecida => {} _ => {} }\n"
            "}\n"
        )
        self.assertTrue(
            validar_exclusao_migrada("exclude_re = []\n", com_braco)
        )
        linha_entrada = (
            "  # motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga\n"
            "  \"^crates/carimbar/src/emissor[.]rs:.*: delete match arm "
            "EstadoOperacao::Enviada [|] EstadoOperacao::Desconhecida in "
            "Emissor<'a>::confirmar_nfse$\",\n"
        )
        entrada = "exclude_re = [\n" + linha_entrada + "]\n"
        self.assertTrue(validar_exclusao_migrada(entrada, sem_braco))
        duplicada = "exclude_re = [\n" + linha_entrada + linha_entrada + "]\n"
        erros = validar_exclusao_migrada(duplicada, com_braco)
        self.assertTrue(any("duplicada" in erro for erro in erros), erros)
        sem_motivo = entrada.replace(
            "  # motivo: braço Enviada/Desconhecida devolve o mesmo EmAndamento do curinga\n",
            "",
        )
        erros_sem_motivo = validar_exclusao_migrada(sem_motivo, com_braco)
        self.assertTrue(erros_sem_motivo)


if __name__ == "__main__":
    unittest.main()
