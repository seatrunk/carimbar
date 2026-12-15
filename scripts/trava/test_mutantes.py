import json
import os
import tempfile
import unittest
from unittest.mock import patch

import comum
import mutantes
from util_teste import criar_repo, escrever


class TestMutantes(unittest.TestCase):
    def test_config_valida_lista_vazia(self):
        validacao = mutantes.validar_config_mutantes("exclude_re = []\n", [])
        self.assertEqual(validacao.erros, [])
        self.assertEqual(validacao.entradas, [])

    def test_config_reprova_chave_nao_permitida(self):
        texto = 'exclude_globs = ["x"]\nexclude_re = []\n'
        validacao = mutantes.validar_config_mutantes(texto, [])
        self.assertTrue(any("chave não permitida" in e for e in validacao.erros))
        texto2 = 'features = ["xsd"]\nexclude_re = []\n'
        validacao2 = mutantes.validar_config_mutantes(texto2, [])
        self.assertTrue(any("features" in e for e in validacao2.erros))

    def test_config_reprova_entrada_sem_motivo_ou_motivo_vazio(self):
        sem = 'exclude_re = [\n  "^foo$",\n]\n'
        validacao = mutantes.validar_config_mutantes(sem, ["a.rs:1: x"])
        self.assertTrue(any("entrada sem motivo" in e for e in validacao.erros))
        vazio = 'exclude_re = [\n  # motivo:   \n  "^foo$",\n]\n'
        validacao2 = mutantes.validar_config_mutantes(vazio, ["a.rs:1: x"])
        self.assertTrue(any("entrada sem motivo" in e for e in validacao2.erros))

    def test_auditoria_casa_nome_completo_com_linha_e_coluna(self):
        linhas = [
            "crates/carimbar/src/types/mod.rs:24:7: replace + with - in soma_zero",
            "crates/carimbar/src/types/mod.rs:24:7: replace - with + in soma_zero",
        ]
        texto_um = (
            "exclude_re = [\n"
            "  # motivo: unico\n"
            "  \"^crates/carimbar/src/types/mod[.]rs:24:7: replace [+] with - in soma_zero$\",\n"
            "]\n"
        )
        um = mutantes.validar_config_mutantes(texto_um, linhas[:1])
        self.assertEqual(um.erros, [])
        self.assertEqual(um.avisos, [])
        texto_linha = (
            "exclude_re = [\n"
            "  # motivo: por linha\n"
            "  \"mod[.]rs:24\",\n"
            "]\n"
        )
        linha = mutantes.validar_config_mutantes(texto_linha, linhas[:1])
        self.assertEqual(linha.erros, [])
        self.assertEqual(linha.avisos, [])
        erro_linha = mutantes.validar_config_mutantes(texto_linha, linhas)
        self.assertEqual(erro_linha.erros, ["exclusão ampla demais: mod[.]rs:24"])
        texto_ausente = (
            "exclude_re = [\n"
            "  # motivo: linha ausente\n"
            "  \"mod[.]rs:99\",\n"
            "]\n"
        )
        ausente = mutantes.validar_config_mutantes(texto_ausente, linhas[:1])
        self.assertEqual(ausente.erros, [])
        self.assertEqual(
            ausente.avisos,
            ["exclusão sem mutante correspondente: mod[.]rs:99"],
        )

    def test_listar_mutantes_usa_nome_completo_do_json(self):
        nomes = [
            "crates/carimbar/src/types/mod.rs:24:7: replace + with - in soma_zero",
        ]
        saida = json.dumps([{"name": nome} for nome in nomes])
        with patch.object(
            mutantes.subprocess,
            "run",
            return_value=mutantes.subprocess.CompletedProcess([], 0, stdout=saida, stderr=""),
        ) as run:
            resultado = mutantes.listar_mutantes(".")
        self.assertEqual(resultado, nomes)
        comando = run.call_args.args[0]
        self.assertIn("--json", comando)
        self.assertIn("--no-config", comando)

    def test_rodar_shard_repete_uma_vez_exit_4_e_registra_resumo(self):
        with tempfile.TemporaryDirectory() as repo:
            log = os.path.join(repo, "shard.log")
            resumo = os.path.join(repo, "summary.md")
            antigo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigos = [4, 0]
                chamadas = []

                def runner(comando, cwd, log_path):
                    chamadas.append(comando)
                    return codigos[len(chamadas) - 1]

                codigo = mutantes.executar_shard(repo, "trava.diff", "3", "30m", log, runner=runner)
                self.assertEqual(codigo, 0)
                self.assertEqual(len(chamadas), 2)
                self.assertEqual(chamadas[0][-2:], ["--shard", "2/4"])
                with open(resumo, "r", encoding="utf-8") as arquivo:
                    texto_resumo = arquivo.read()
                self.assertIn("repetição", texto_resumo)
                with open(log, "r", encoding="utf-8") as arquivo:
                    texto_log = arquivo.read()
                self.assertIn("baseline falhou", texto_log)
                self.assertIn("repetindo uma vez", texto_log)

                os.remove(resumo)
                chamadas.clear()
                codigos = [4, 4]

                def runner_duplo(comando, cwd, log_path):
                    chamadas.append(comando)
                    return codigos[len(chamadas) - 1]

                codigo2 = mutantes.executar_shard(
                    repo, "trava.diff", "1", "30m", log, runner=runner_duplo
                )
                self.assertEqual(codigo2, 4)
                self.assertEqual(len(chamadas), 2)

                os.remove(resumo)
                chamadas.clear()
                codigos = [0]

                def runner_ok(comando, cwd, log_path):
                    chamadas.append(comando)
                    return 0

                codigo3 = mutantes.executar_shard(
                    repo, "trava.diff", "1", "30m", log, runner=runner_ok
                )
                self.assertEqual(codigo3, 0)
                self.assertEqual(len(chamadas), 1)
                self.assertFalse(os.path.exists(resumo))
            finally:
                if antigo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo

    def test_config_conta_zero_um_e_mais_de_um_match(self):
        linhas = [
            "crates/a/src/lib.rs:1: replace foo with bar",
            "crates/a/src/lib.rs:2: replace baz with qux",
        ]
        texto_zero = (
            "exclude_re = [\n"
            "  # motivo: inexistente\n"
            "  \"^nao_casa$\",\n"
            "]\n"
        )
        zero = mutantes.validar_config_mutantes(texto_zero, linhas)
        self.assertEqual(zero.erros, [])
        self.assertEqual(len(zero.avisos), 1)
        texto_um = (
            "exclude_re = [\n"
            "  # motivo: unico\n"
            "  \"^crates/a/src/lib.rs:1:\",\n"
            "]\n"
        )
        um = mutantes.validar_config_mutantes(texto_um, linhas)
        self.assertEqual(um.erros, [])
        self.assertEqual(um.avisos, [])
        texto_muitos = (
            "exclude_re = [\n"
            "  # motivo: amplo\n"
            "  \"replace\",\n"
            "]\n"
        )
        muitos = mutantes.validar_config_mutantes(texto_muitos, linhas)
        self.assertEqual(muitos.erros, ["exclusão ampla demais: replace"])

    def test_auditar_supressoes_skip_e_dependencia_mutants(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "Cargo.toml": "[workspace]\nmembers = [\"crates/x\"]\n",
                "crates/x/Cargo.toml": (
                    "[package]\nname = \"x\"\nversion = \"0.1.0\"\n"
                    "[dev-dependencies]\nmutants = \"0.1\"\n"
                ),
                "crates/x/src/lib.rs": (
                    "fn ok() {}\n"
                    "#[mutants::skip]\n"
                    "fn pulado() {}\n"
                ),
            }
            criar_repo(repo, base)
            ocorrencias, dependencias = mutantes.auditar_supressoes(repo)
            self.assertEqual(ocorrencias, ["crates/x/src/lib.rs:2"])
            self.assertEqual(dependencias, ["crates/x/Cargo.toml"])
            self.assertTrue(mutantes.detectar_dependencia_mutants({"dependencies": {"x": "1"}}) is False)
            self.assertTrue(
                mutantes.detectar_dependencia_mutants(
                    {"dev-dependencies": {"mutants": {"package": "mutants", "version": "1"}}}
                )
            )

    def test_resultado_shard_missed_timeout_unviable_caught(self):
        with tempfile.TemporaryDirectory() as repo:
            saida = os.path.join(repo, "mutants.out")
            os.makedirs(saida)
            nome_missed = "crates/a/src/lib.rs:10:5: replace foo with bar"
            outcomes = {
                "outcomes": [
                    {"scenario": "Baseline", "summary": "Success"},
                    {"scenario": {"Mutant": {"name": "m_caught"}}, "summary": "CaughtMutant"},
                    {"scenario": {"Mutant": {"name": "m_timeout"}}, "summary": "Timeout"},
                    {"scenario": {"Mutant": {"name": "m_unviable"}}, "summary": "Unviable"},
                    {"scenario": {"Mutant": {"name": nome_missed}}, "summary": "MissedMutant"},
                ]
            }
            escrever(repo, "mutants.out/outcomes.json", json.dumps(outcomes))
            escrever(repo, "mutants.out/missed.txt", nome_missed + "\n")
            resultado = mutantes.avaliar_resultado_shard(repo, 2, "", saida)
            self.assertFalse(resultado.passou)
            self.assertEqual(resultado.missed, [nome_missed])
            linhas = "\n".join(mutantes.linhas_resultado_shard(1, resultado))
            self.assertIn(nome_missed, linhas)

            outcomes_permitidos = {
                "outcomes": [
                    {"scenario": "Baseline", "summary": "Success"},
                    {"scenario": {"Mutant": {"name": "m_caught"}}, "summary": "CaughtMutant"},
                    {"scenario": {"Mutant": {"name": "m_timeout"}}, "summary": "Timeout"},
                    {"scenario": {"Mutant": {"name": "m_unviable"}}, "summary": "Unviable"},
                ]
            }
            escrever(repo, "mutants.out/outcomes.json", json.dumps(outcomes_permitidos))
            escrever(repo, "mutants.out/missed.txt", "")
            permitido = mutantes.avaliar_resultado_shard(repo, 3, "", saida)
            self.assertTrue(permitido.passou)
            self.assertEqual(permitido.missed, [])

            escrever(repo, "mutants.out/outcomes.json", json.dumps({"outcomes": [{"scenario": "Baseline", "summary": "Success"}]}))
            vazio = mutantes.avaliar_resultado_shard(repo, 0, "", saida)
            self.assertTrue(vazio.passou)
            self.assertTrue(vazio.nada_a_mutar)
            self.assertEqual(vazio.mensagem, "nada a mutar")

            sem_outcomes = os.path.join(repo, "outro")
            os.makedirs(sem_outcomes)
            erro = mutantes.avaliar_resultado_shard(repo, 1, "", sem_outcomes)
            self.assertFalse(erro.passou)
            self.assertIn("exit code 1", erro.mensagem)
            sem_rust = mutantes.avaliar_resultado_shard(
                repo,
                0,
                "INFO Diff changes no Rust source files\n",
                sem_outcomes,
            )
            self.assertTrue(sem_rust.passou)
            self.assertEqual(sem_rust.mensagem, "nada a mutar")

    def test_timeout_124_mensagem_log_e_resumo(self):
        with tempfile.TemporaryDirectory() as repo:
            resultado = mutantes.avaliar_resultado_shard(repo, 124, "", os.path.join(repo, "x"))
            self.assertFalse(resultado.passou)
            self.assertEqual(resultado.mensagem, "diff grande demais: quebre a tarefa")
            linhas = "\n".join(mutantes.linhas_resultado_shard(2, resultado))
            self.assertIn("diff grande demais: quebre a tarefa", linhas)

            log = os.path.join(repo, "shard.log")
            escrever(repo, "shard.log", "")
            json_saida = os.path.join(repo, "shard.json")
            resumo = os.path.join(repo, "summary.md")
            antigo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigo = mutantes.resultado_shard_cli(repo, "2", log, 124, json_saida)
            finally:
                if antigo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo
            self.assertEqual(codigo, 1)
            with open(resumo, "r", encoding="utf-8") as arquivo:
                texto_resumo = arquivo.read()
            self.assertIn("diff grande demais: quebre a tarefa", texto_resumo)
            with open(log, "r", encoding="utf-8") as arquivo:
                texto_log = arquivo.read()
            self.assertIn("diff grande demais: quebre a tarefa", texto_log)
            with open(json_saida, "r", encoding="utf-8") as arquivo:
                dados = json.load(arquivo)
            self.assertFalse(dados["passou"])
            self.assertEqual(dados["mensagem"], "diff grande demais: quebre a tarefa")

    def test_consolidar_verifica_sucesso_lista_missed_e_valvulas(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                ".github/workflows/x.yml": "name: X\n",
                "scripts/trava/a.py": "x = 1\n",
            }
            head = {
                ".github/workflows/x.yml": "name: X\non: {}\n",
                "scripts/trava/a.py": "x = 2\n",
            }
            sha = criar_repo(repo, base, head)
            artefatos = os.path.join(repo, "artefatos")
            os.makedirs(artefatos)
            for shard in (1, 2, 3, 4):
                dados = {
                    "shard": shard,
                    "status": "ok",
                    "passou": True,
                    "mensagem": "nada a mutar",
                    "missed": [],
                }
                if shard == 1:
                    dados = {
                        "shard": 1,
                        "status": "falhou",
                        "passou": False,
                        "mensagem": "mutantes missed",
                        "missed": ["crates/a/src/lib.rs:3: replace x with y"],
                    }
                with open(os.path.join(artefatos, f"mutantes-shard-{shard}.json"), "w", encoding="utf-8") as arquivo:
                    json.dump(dados, arquivo)
            ok, linhas = mutantes.consolidar(
                repo,
                sha,
                artefatos,
                "success",
                [],
                "",
            )
            self.assertFalse(ok)
            texto = "\n".join(linhas)
            self.assertIn("crates/a/src/lib.rs:3: replace x with y", texto)
            self.assertIn("VÁLVULAS USADAS", texto)
            self.assertIn(".github/workflows/x.yml", texto)
            self.assertIn("scripts/trava/a.py", texto)

            for shard in (1, 2, 3, 4):
                with open(os.path.join(artefatos, f"mutantes-shard-{shard}.json"), "w", encoding="utf-8") as arquivo:
                    json.dump(
                        {
                            "shard": shard,
                            "status": "ok",
                            "passou": True,
                            "mensagem": "nada a mutar",
                            "missed": [],
                        },
                        arquivo,
                    )
            ok2, linhas2 = mutantes.consolidar(
                repo,
                sha,
                artefatos,
                "failure",
                ["sem-vermelho"],
                "Sem vermelho: motivo",
            )
            self.assertFalse(ok2)
            self.assertIn("sem-vermelho: motivo", "\n".join(linhas2))
            ok3, _ = mutantes.consolidar(repo, sha, artefatos, "success", [], "")
            self.assertTrue(ok3)

    def test_auditoria_propaga_erros_e_avisos_ate_resumo_consolidado(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: amplo\n"
                    "  \"replace\",\n"
                    "  # motivo: sem match\n"
                    "  \"^nao_casa$\",\n"
                    "]\n"
                ),
                "crates/x/Cargo.toml": "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
                "crates/x/src/lib.rs": (
                    "fn ok() {}\n"
                    "#[mutants::skip]\n"
                    "fn pulado() {}\n"
                ),
                "scripts/trava/a.py": "x = 1\n",
            }
            sha = criar_repo(repo, base)
            diff = os.path.join(repo, "trava.diff")
            auditoria = os.path.join(repo, "auditoria.json")
            log = os.path.join(repo, "shard.log")
            linhas_mutantes = [
                "crates/x/src/lib.rs:1: replace ok with ???",
                "crates/x/src/lib.rs:2: replace foo with bar",
            ]
            with patch.object(mutantes, "listar_mutantes", return_value=linhas_mutantes):
                codigo_prep = mutantes.preparar_cli(repo, "", diff, auditoria)
            self.assertEqual(codigo_prep, 1)
            with open(auditoria, "r", encoding="utf-8") as arquivo:
                dados_auditoria = json.load(arquivo)
            self.assertIn("exclusão ampla demais: replace", dados_auditoria["erros"])
            self.assertIn(
                "supressão proibida: crates/x/src/lib.rs:2",
                dados_auditoria["erros"],
            )
            self.assertIn(
                "exclusão sem mutante correspondente: ^nao_casa$",
                dados_auditoria["avisos"],
            )

            artefatos = os.path.join(repo, "artefatos")
            os.makedirs(artefatos)
            for shard in (1, 2):
                saida_json = os.path.join(artefatos, f"mutantes-shard-{shard}.json")
                codigo_shard = mutantes.resultado_shard_cli(
                    repo,
                    str(shard),
                    log,
                    codigo_prep,
                    saida_json,
                    auditoria,
                )
                self.assertEqual(codigo_shard, 1)
                with open(saida_json, "r", encoding="utf-8") as arquivo:
                    dados_shard = json.load(arquivo)
                self.assertFalse(dados_shard["passou"])
                self.assertIn("exclusão ampla demais: replace", dados_shard["mensagem"])
                self.assertIn(
                    "supressão proibida: crates/x/src/lib.rs:2",
                    dados_shard["mensagem"],
                )
                self.assertNotIn("erro do cargo-mutants", dados_shard["mensagem"])
                self.assertEqual(
                    dados_shard["avisos_auditoria"],
                    ["exclusão sem mutante correspondente: ^nao_casa$"],
                )
            for shard in (3, 4):
                escrever(
                    repo,
                    f"artefatos/mutantes-shard-{shard}.json",
                    json.dumps(
                        {
                            "shard": shard,
                            "status": "ok",
                            "passou": True,
                            "mensagem": "nada a mutar",
                            "missed": [],
                        }
                    ),
                )
            ok, linhas = mutantes.consolidar(repo, sha, artefatos, "failure", [], "")
            self.assertFalse(ok)
            self.assertEqual(linhas.count("exclusão ampla demais: replace"), 1)
            self.assertEqual(linhas.count("supressão proibida: crates/x/src/lib.rs:2"), 1)
            self.assertEqual(
                linhas.count("aviso: exclusão sem mutante correspondente: ^nao_casa$"),
                1,
            )


if __name__ == "__main__":
    unittest.main()
