import json
import os
import tempfile
import unittest
from pathlib import Path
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

    def test_auditoria_exclusao_por_nome_casa_um_mutante(self):
        linhas = [
            "crates/carimbar/src/types/mod.rs:24:7: replace + with - in soma_zero",
            "crates/carimbar/src/types/mod.rs:999:7: replace - with + in soma_zero",
        ]
        texto_um = (
            "exclude_re = [\n"
            "  # motivo: unico\n"
            "  \"^crates/carimbar/src/types/mod[.]rs:.*: replace [+] with - in soma_zero$\",\n"
            "]\n"
        )
        um = mutantes.validar_config_mutantes(texto_um, linhas[:1])
        self.assertEqual(um.erros, [])
        self.assertEqual(um.avisos, [])

        texto_duas_linhas = (
            "exclude_re = [\n"
            "  # motivo: por nome\n"
            "  \"^crates/carimbar/src/types/mod[.]rs:.*soma_zero$\",\n"
            "]\n"
        )
        duas = mutantes.validar_config_mutantes(texto_duas_linhas, linhas)
        self.assertEqual(duas.erros, ["exclusão ampla demais: ^crates/carimbar/src/types/mod[.]rs:.*soma_zero$"])

        texto_linha_fixa = (
            "exclude_re = [\n"
            "  # motivo: por linha\n"
            "  \"^crates/carimbar/src/types/mod[.]rs:24:7: replace [+] with - in soma_zero$\",\n"
            "]\n"
        )
        linha = mutantes.validar_config_mutantes(texto_linha_fixa, linhas[:1])
        self.assertTrue(any("número de linha" in e for e in linha.erros))

        texto_ausente = (
            "exclude_re = [\n"
            "  # motivo: linha ausente\n"
            "  \"^crates/carimbar/src/types/mod[.]rs:.*soma_inexistente$\",\n"
            "]\n"
        )
        ausente = mutantes.validar_config_mutantes(texto_ausente, linhas[:1])
        self.assertEqual(ausente.erros, [])
        self.assertEqual(
            ausente.avisos,
            ["exclusão sem mutante correspondente: ^crates/carimbar/src/types/mod[.]rs:.*soma_inexistente$"],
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
                self.assertEqual(chamadas[0][-4:], ["--sharding", "round-robin", "--shard", "2/8"])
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

    def test_comando_shard_parte_3_e_parte_8(self):
        with tempfile.TemporaryDirectory() as repo:
            log = os.path.join(repo, "shard.log")
            chamadas = []

            def runner(comando, cwd, log_path):
                chamadas.append(comando)
                return 0

            codigo = mutantes.executar_shard(repo, "trava.diff", "3", "30m", log, runner=runner)
            self.assertEqual(codigo, 0)
            self.assertEqual(chamadas[0][-4:], ["--sharding", "round-robin", "--shard", "2/8"])

            chamadas.clear()
            codigo8 = mutantes.executar_shard(repo, "trava.diff", "8", "30m", log, runner=runner)
            self.assertEqual(codigo8, 0)
            self.assertEqual(chamadas[0][-4:], ["--sharding", "round-robin", "--shard", "7/8"])

    def test_config_conta_zero_um_e_mais_de_um_match(self):
        linhas = [
            "crates/a/src/lib.rs:1: replace foo with bar in alvo",
            "crates/a/src/lib.rs:2: replace baz with qux in alvo",
        ]
        texto_zero = (
            "exclude_re = [\n"
            "  # motivo: inexistente\n"
            "  \"^crates/a/src/lib[.]rs:.*: replace foo with bar in alvo_inexistente$\",\n"
            "]\n"
        )
        zero = mutantes.validar_config_mutantes(texto_zero, linhas)
        self.assertEqual(zero.erros, [])
        self.assertEqual(len(zero.avisos), 1)
        texto_um = (
            "exclude_re = [\n"
            "  # motivo: unico\n"
            "  \"^crates/a/src/lib[.]rs:.*: replace foo with bar in alvo$\",\n"
            "]\n"
        )
        um = mutantes.validar_config_mutantes(texto_um, linhas)
        self.assertEqual(um.erros, [])
        self.assertEqual(um.avisos, [])
        texto_muitos = (
            "exclude_re = [\n"
            "  # motivo: amplo\n"
            "  \"^crates/a/src/lib[.]rs:.*: replace .* in alvo$\",\n"
            "]\n"
        )
        muitos = mutantes.validar_config_mutantes(texto_muitos, linhas)
        self.assertEqual(
            muitos.erros,
            ["exclusão ampla demais: ^crates/a/src/lib[.]rs:.*: replace .* in alvo$"],
        )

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

            for conteudo_invalido in (
                {},
                {"outcomes": {}},
                [],
                {"total_mutants": 0},
            ):
                with open(os.path.join(saida, "outcomes.json"), "w", encoding="utf-8") as arquivo:
                    json.dump(conteudo_invalido, arquivo)
                invalido = mutantes.avaliar_resultado_shard(repo, 0, "", saida)
                self.assertFalse(invalido.passou, conteudo_invalido)
                self.assertIn("outcomes.json inválido", invalido.mensagem)

            escrever(repo, "mutants.out/outcomes.json", json.dumps({"outcomes": [{"scenario": "Baseline", "summary": "Success"}]}))
            anunciado_sem_resultado = mutantes.avaliar_resultado_shard(
                repo,
                0,
                "Found 25 mutants to test\n",
                saida,
            )
            self.assertFalse(anunciado_sem_resultado.passou)
            self.assertIn("25 anunciados", anunciado_sem_resultado.mensagem)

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

    def test_timeout_124_mensagem_fase_tempo_sempre_reprova(self):
        with tempfile.TemporaryDirectory() as repo:
            resultado = mutantes.avaliar_resultado_shard(repo, 124, "", os.path.join(repo, "x"), teto="30m")
            self.assertFalse(resultado.passou)
            self.assertIn("build", resultado.mensagem)
            self.assertIn("30m", resultado.mensagem)
            for log, fase in (
                ("Build    Unmutated baseline ... 12s", "build"),
                ("Test     Unmutated baseline ... 8s", "baseline"),
                ("Test     crates/carimbar/src/emissor.rs:682:17: replace x with y in f ... 3s", "mutação"),
            ):
                resultado_fase = mutantes.avaliar_resultado_shard(repo, 124, log, os.path.join(repo, "x"), teto="45m")
                self.assertFalse(resultado_fase.passou)
                self.assertIn(fase, resultado_fase.mensagem)
                self.assertIn("45m", resultado_fase.mensagem)
            linhas = "\n".join(mutantes.linhas_resultado_shard(2, resultado))
            self.assertIn(resultado.mensagem, linhas)

            log = os.path.join(repo, "shard.log")
            escrever(repo, "shard.log", "")
            json_saida = os.path.join(repo, "shard.json")
            resumo = os.path.join(repo, "summary.md")
            antigo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigo = mutantes.resultado_shard_cli(repo, "2", log, 124, json_saida, teto="30m")
            finally:
                if antigo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo
            self.assertEqual(codigo, 1)
            with open(resumo, "r", encoding="utf-8") as arquivo:
                texto_resumo = arquivo.read()
            self.assertIn("timeout (30m)", texto_resumo)
            with open(log, "r", encoding="utf-8") as arquivo:
                texto_log = arquivo.read()
            self.assertIn("timeout (30m)", texto_log)
            with open(json_saida, "r", encoding="utf-8") as arquivo:
                dados = json.load(arquivo)
            self.assertFalse(dados["passou"])
            self.assertIn("timeout (30m)", dados["mensagem"])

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
            for shard in range(1, 9):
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

            for shard in range(1, 9):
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
                    "  \"^crates/x/src/lib[.]rs:.*: .* in alvo$\",\n"
                    "  # motivo: sem match\n"
                    "  \"^crates/x/src/lib[.]rs:.*: replace x with y in nao_casa$\",\n"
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
                "crates/x/src/lib.rs:1: replace ok with ??? in alvo",
                "crates/x/src/lib.rs:2: replace foo with bar in alvo",
            ]
            with patch.object(mutantes, "listar_mutantes", return_value=linhas_mutantes):
                codigo_prep = mutantes.preparar_cli(repo, "", diff, auditoria)
            self.assertEqual(codigo_prep, 1)
            with open(auditoria, "r", encoding="utf-8") as arquivo:
                dados_auditoria = json.load(arquivo)
            self.assertIn(
                "exclusão ampla demais: ^crates/x/src/lib[.]rs:.*: .* in alvo$",
                dados_auditoria["erros"],
            )
            self.assertIn(
                "supressão proibida: crates/x/src/lib.rs:2",
                dados_auditoria["erros"],
            )
            self.assertIn(
                "exclusão sem mutante correspondente: ^crates/x/src/lib[.]rs:.*: replace x with y in nao_casa$",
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
                self.assertIn(
                    "exclusão ampla demais: ^crates/x/src/lib[.]rs:.*: .* in alvo$",
                    dados_shard["mensagem"],
                )
                self.assertIn(
                    "supressão proibida: crates/x/src/lib.rs:2",
                    dados_shard["mensagem"],
                )
                self.assertNotIn("erro do cargo-mutants", dados_shard["mensagem"])
                self.assertEqual(
                    dados_shard["avisos_auditoria"],
                    ["exclusão sem mutante correspondente: ^crates/x/src/lib[.]rs:.*: replace x with y in nao_casa$"],
                )
            for shard in range(3, 9):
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
            self.assertEqual(
                linhas.count("exclusão ampla demais: ^crates/x/src/lib[.]rs:.*: .* in alvo$"),
                1,
            )
            self.assertEqual(linhas.count("supressão proibida: crates/x/src/lib.rs:2"), 1)
            self.assertEqual(
                linhas.count(
                    "aviso: exclusão sem mutante correspondente: ^crates/x/src/lib[.]rs:.*: replace x with y in nao_casa$"
                ),
                1,
            )

    def test_regex_exclusao_aceita_subconjunto_comum(self):
        texto = (
            "exclude_re = [\n"
            "  # motivo: valido\n"
            "  \"^crates/x/src/lib[.]rs:.*: replace [a-z]+ with [a-z]+ in f$\",\n"
            "]\n"
        )
        linhas = ["crates/x/src/lib.rs:10:5: replace foo with bar in f"]
        validacao = mutantes.validar_config_mutantes(texto, linhas)
        self.assertEqual(validacao.erros, [])
        self.assertEqual(validacao.avisos, [])

    def test_regex_exclusao_reprova_fora_do_dialeto_comum(self):
        padroes = [
            "(?=a)",
            "(?!a)",
            "(?<=a)",
            "(?<!a)",
            "^(a)\\1$",
            "(?i)abc",
            "(?P<nome>a)",
            "\\p{L}",
            "^crates/x/src/lib[.]rs:.*: replace [a~~b] with x in f$",
            "^crates/x/src/lib[.]rs:.*: replace [a--b] with x in f$",
            "^crates/x/src/lib[.]rs:.*: replace [a&&b] with x in f$",
            "^crates/x/src/lib[.]rs:.*: replace [[ab]] with x in f$",
        ]
        for padrao in padroes:
            texto = (
                "exclude_re = [\n"
                "  # motivo: proibido\n"
                f"  '{padrao}',\n"
                "]\n"
            )
            validacao = mutantes.validar_config_mutantes(texto, ["a"])
            self.assertTrue(
                any("dialeto comum" in erro for erro in validacao.erros),
                (padrao, validacao.erros),
            )

    def test_regex_exclusao_exige_nome_de_funcao_e_unicidade(self):
        posicao = (
            "exclude_re = [\n"
            "  # motivo: posicional\n"
            "  \"^crates/x/src/lib[.]rs:.*: replace a with b$\",\n"
            "]\n"
        )
        validacao = mutantes.validar_config_mutantes(
            posicao,
            ["crates/x/src/lib.rs:1: replace a with b in f"],
        )
        self.assertTrue(
            any("nome da função" in erro for erro in validacao.erros),
            validacao.erros,
        )
        entrada = (
            "  # motivo: unico\n"
            "  \"^crates/x/src/lib[.]rs:.*: replace a with b in f$\",\n"
        )
        duplicada = "exclude_re = [\n" + entrada + entrada + "]\n"
        validacao_duplicada = mutantes.validar_config_mutantes(
            duplicada,
            ["crates/x/src/lib.rs:1: replace a with b in f"],
        )
        self.assertTrue(
            any("duplicada" in erro for erro in validacao_duplicada.erros),
            validacao_duplicada.erros,
        )

    def test_auditoria_supressao_tolera_espacos_positivo_e_negativo(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "Cargo.toml": "[workspace]\nmembers = [\"crates/x\"]\n",
                "crates/x/Cargo.toml": "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
                "crates/x/src/lib.rs": (
                    "fn a() {}\n"
                    "#[mutants :: skip]\n"
                    "fn b() {}\n"
                    "#[mutants\t::\tskip]\n"
                    "fn c() {}\n"
                    "#[mutants\n"
                    "    :: skip]\n"
                    "fn d() {}\n"
                    "#[mutants::\n"
                    "skip]\n"
                    "fn e() {}\n"
                    "fn mutants_nao_skip() {}\n"
                    "#[mutants::not_skip]\n"
                    "fn f() {}\n"
                ),
            }
            criar_repo(repo, base)
            ocorrencias, dependencias = mutantes.auditar_supressoes(repo)
            self.assertEqual(
                ocorrencias,
                [
                    "crates/x/src/lib.rs:2",
                    "crates/x/src/lib.rs:4",
                    "crates/x/src/lib.rs:6",
                    "crates/x/src/lib.rs:9",
                ],
            )
            self.assertEqual(dependencias, [])

    def test_repeticao_shard_respeita_tempo_restante_do_job(self):
        with tempfile.TemporaryDirectory() as repo:
            log = os.path.join(repo, "shard.log")
            agora = [1000.0]
            chamadas = []

            def runner(comando, cwd, log_path):
                chamadas.append(comando)
                agora[0] += 1200.0
                return 4 if len(chamadas) == 1 else 0

            def relogio():
                return agora[0]

            codigo = mutantes.executar_shard(
                repo,
                "trava.diff",
                "1",
                "30m",
                log,
                runner=runner,
                inicio_job=1000.0,
                limite_job="50m",
                relogio=relogio,
            )
            self.assertEqual(codigo, 0)
            self.assertEqual(len(chamadas), 2)
            self.assertEqual(chamadas[1][1], "1740s")
            self.assertLessEqual(mutantes.segundos_duracao(chamadas[1][1]), 30 * 60)
            self.assertLessEqual(mutantes.segundos_duracao(chamadas[1][1]), 50 * 60 - 1200 - 60)

            log2 = os.path.join(repo, "shard2.log")
            chamadas.clear()
            agora[0] = 1000.0

            def runner_lento(comando, cwd, log_path):
                chamadas.append(comando)
                agora[0] += 2940.0
                return 4

            codigo2 = mutantes.executar_shard(
                repo,
                "trava.diff",
                "1",
                "30m",
                log2,
                runner=runner_lento,
                inicio_job=1000.0,
                limite_job="50m",
                relogio=relogio,
            )
            self.assertEqual(codigo2, 4)
            self.assertEqual(len(chamadas), 1)
            with open(log2, "r", encoding="utf-8") as arquivo:
                self.assertIn("tempo restante do job insuficiente", arquivo.read())

    def test_leitura_saida_invalida_utf8_usa_replace(self):
        with tempfile.TemporaryDirectory() as repo:
            log = os.path.join(repo, "saida.log")
            comando = [
                "python3",
                "-c",
                "import sys; sys.stdout.buffer.write(b'ok \\xff\\xfe fim\\n')",
            ]
            codigo = mutantes._rodar_com_log(comando, repo, log)
            self.assertEqual(codigo, 0)
            with open(log, "r", encoding="utf-8", errors="replace") as arquivo:
                texto = arquivo.read()
            self.assertIn("ok", texto)
            self.assertIn("fim", texto)
            self.assertIn("\ufffd", texto)

    def test_sem_outcomes_found_10_20_100_reprova(self):
        with tempfile.TemporaryDirectory() as repo:
            saida = os.path.join(repo, "mutants.out")
            os.makedirs(saida)
            for quantidade in (10, 20, 100):
                resultado = mutantes.avaliar_resultado_shard(
                    repo,
                    0,
                    f"Found {quantidade} mutants to test\n",
                    saida,
                )
                self.assertFalse(resultado.passou, quantidade)
                self.assertIn("outcomes.json ausente", resultado.mensagem)
            zero = mutantes.avaliar_resultado_shard(
                repo,
                0,
                "Found 0 mutants to test\n",
                saida,
            )
            self.assertTrue(zero.passou)
            self.assertEqual(zero.mensagem, "nada a mutar")

    def test_shard_sem_mutantes_com_saida_real_passa_e_grava_json(self):
        with tempfile.TemporaryDirectory() as repo:
            saida = os.path.join(repo, "mutants.out")
            os.makedirs(saida)
            escrever(repo, "mutants.out/missed.txt", "")
            escrever(repo, "mutants.out/caught.txt", "")
            escrever(repo, "mutants.out/unviable.txt", "")
            escrever(repo, "mutants.out/timeout.txt", "")
            escrever(
                repo,
                "shard.log",
                "Found 0 mutants to test\n"
                "WARN cargo_mutants::lab: No mutants found under the active filters\n",
            )
            log = os.path.join(repo, "shard.log")
            json_saida = os.path.join(repo, "shard.json")
            resumo = os.path.join(repo, "summary.md")
            antigo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigo = mutantes.resultado_shard_cli(
                    repo, "8", log, 0, json_saida, teto="30m"
                )
            finally:
                if antigo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo
            self.assertEqual(codigo, 0)
            with open(json_saida, "r", encoding="utf-8") as arquivo:
                dados = json.load(arquivo)
            self.assertTrue(dados["passou"])
            self.assertTrue(dados["nada_a_mutar"])
            self.assertEqual(dados["mensagem"], "nada a mutar")
            with open(resumo, "r", encoding="utf-8") as arquivo:
                self.assertIn("mutantes shard 8/8", arquivo.read())

    def test_decodificacao_invalida_usa_replace_em_cada_leitura(self):
        with tempfile.TemporaryDirectory() as repo:
            bin_dir = os.path.join(repo, "bin")
            os.makedirs(bin_dir)
            cargo = os.path.join(bin_dir, "cargo")

            def instalar_cargo(corpo):
                with open(cargo, "w", encoding="utf-8") as arquivo:
                    arquivo.write("#!/usr/bin/env python3\nimport sys\n" + corpo)
                os.chmod(cargo, 0o755)

            antigo_path = os.environ.get("PATH", "")
            os.environ["PATH"] = bin_dir + os.pathsep + antigo_path
            try:
                instalar_cargo(
                    "sys.stdout.buffer.write("
                    "b'[{\"name\":\"crates/x/src/lib.rs:1: replace \\xff in f\"}]')\n"
                )
                nomes = mutantes.listar_mutantes(repo)
                self.assertEqual(len(nomes), 1)
                self.assertIn("\ufffd", nomes[0])

                instalar_cargo(
                    "sys.stdout.buffer.write(b'test a ... ok\\n\\xff\\n')\n"
                )
                codigo, mensagem = mutantes.executar_baseline_idempotente(repo)
                self.assertEqual(codigo, 0)
                self.assertIn("idempotente", mensagem)
            finally:
                os.environ["PATH"] = antigo_path

            criar_repo(
                repo,
                {
                    "Cargo.toml": "[workspace]\nmembers = [\"crates/x\"]\n",
                    "crates/x/Cargo.toml": "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
                    "crates/x/src/lib.rs": "fn ok() {}\n",
                },
            )
            with open(
                os.path.join(repo, "crates/x/src/lib.rs"), "wb"
            ) as arquivo:
                arquivo.write(b"// \xff\nfn ok() {}\n")
            ocorrencias, dependencias = mutantes.auditar_supressoes(repo)
            self.assertEqual(ocorrencias, [])
            self.assertEqual(dependencias, [])

            log = os.path.join(repo, "shard.log")
            with open(log, "wb") as arquivo:
                arquivo.write(b"nada a mutar\n\xff\n")
            json_saida = os.path.join(repo, "shard.json")
            resumo = os.path.join(repo, "summary.md")
            antigo_resumo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigo = mutantes.resultado_shard_cli(
                    repo, "1", log, 0, json_saida, teto="30m"
                )
            finally:
                if antigo_resumo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo_resumo
            self.assertEqual(codigo, 0)
            with open(json_saida, "r", encoding="utf-8") as arquivo:
                dados = json.load(arquivo)
            self.assertTrue(dados["passou"])
            self.assertEqual(dados["mensagem"], "nada a mutar")

    def test_parser_exclude_re_unico_em_comum(self):
        self.assertTrue(hasattr(comum, "localizar_linhas_itens_exclude_re"))
        self.assertTrue(hasattr(comum, "analisar_config_mutantes"))
        self.assertFalse(hasattr(mutantes, "localizar_linhas_itens_exclude_re"))
        texto = (
            "exclude_re = [\n"
            "  # motivo: alfa\n"
            "  \"^a$\",\n"
            "]\n"
        )
        erros, entradas = comum.analisar_config_mutantes(texto)
        self.assertEqual(erros, [])
        self.assertEqual(entradas, [("alfa", "^a$")])
        erros2, entradas2 = comum.analisar_config_mutantes("exclude_re = [\n  \"^b$\",\n]\n")
        self.assertTrue(any("sem motivo" in erro for erro in erros2))
        self.assertEqual(entradas2, [])

    def test_baseline_idempotente_roda_duas_vezes_e_reprova_flaky(self):
        with tempfile.TemporaryDirectory() as repo:
            chamadas = []

            def runner_ok(comando, cwd, volta):
                chamadas.append((comando, cwd, volta))
                return 0, "running 2 tests\ntest a ... ok\ntest b ... ok\n"

            codigo, mensagem = mutantes.executar_baseline_idempotente(repo, runner=runner_ok)
            self.assertEqual(codigo, 0)
            self.assertIn("idempotente", mensagem)
            self.assertEqual([c[2] for c in chamadas], [1, 2])
            self.assertEqual(chamadas[0][1], chamadas[1][1])

            def runner_flaky(comando, cwd, volta):
                if volta == 1:
                    return 0, "running 2 tests\ntest a ... ok\ntest flaky ... ok\n"
                return 101, "running 2 tests\ntest a ... ok\ntest flaky ... FAILED\n"

            codigo2, mensagem2 = mutantes.executar_baseline_idempotente(repo, runner=runner_flaky)
            self.assertEqual(codigo2, 1)
            self.assertIn("não idempotente", mensagem2)
            self.assertIn("flaky", mensagem2)

            def runner_falha_depois_passa(comando, cwd, volta):
                if volta == 1:
                    return 101, "running 2 tests\ntest a ... ok\ntest flaky ... FAILED\n"
                return 0, "running 2 tests\ntest a ... ok\ntest flaky ... ok\n"

            codigo3, mensagem3 = mutantes.executar_baseline_idempotente(
                repo, runner=runner_falha_depois_passa
            )
            self.assertEqual(codigo3, 1)
            self.assertIn("não idempotente", mensagem3)
            self.assertIn("flaky", mensagem3)

            for volta_travada in (1, 2):
                def runner_timeout(comando, cwd, volta, alvo=volta_travada):
                    if volta == alvo:
                        return 124, "running 2 tests\n"
                    return 0, "running 2 tests\ntest a ... ok\n"

                codigo_t, mensagem_t = mutantes.executar_baseline_idempotente(
                    repo, runner=runner_timeout, teto="10m"
                )
                self.assertEqual(codigo_t, 1)
                self.assertEqual(
                    mensagem_t,
                    mutantes.mensagem_timeout("10m", "baseline"),
                )
                self.assertIn("10m", mensagem_t)
                self.assertIn("baseline", mensagem_t)

    def test_mutacao_dirigida_para_pr_so_de_testes_e_config(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/emissor.rs": "pub struct Emissor;\nimpl Emissor { pub fn confirmar_nfse(&mut self) {} }\n",
                "crates/carimbar/src/journal.rs": "pub struct Journal;\nimpl Journal { pub fn marcar_autorizada(&mut self) {} }\n",
                "crates/carimbar/tests/emissor.rs": (
                    "#[test]\nfn antigo() { assert!(true); }\n"
                ),
            }
            head = {
                "crates/carimbar/tests/emissor.rs": (
                    "#[test]\nfn antigo() { assert!(true); }\n"
                    "#[test]\nfn novo() { let mut e = Emissor; e.confirmar_nfse(); }\n"
                ),
                ".cargo/mutants.toml": "exclude_re = []\n",
            }
            sha = criar_repo(repo, base, head)
            alvos = mutantes.alvos_mutacao_dirigida(repo, sha)
            self.assertEqual(
                alvos,
                [("crates/carimbar/src/emissor.rs", ["confirmar_nfse"])],
            )
            log = os.path.join(repo, "shard.log")
            chamadas = []

            def runner(comando, cwd, log_path):
                chamadas.append(comando)
                return 0

            codigo = mutantes.executar_shard(
                repo, "trava.diff", "1", "30m", log, runner=runner, base_ref=sha
            )
            self.assertEqual(codigo, 0)
            self.assertEqual(len(chamadas), 1)
            self.assertIn("--file", chamadas[0])
            self.assertIn("crates/carimbar/src/emissor.rs", chamadas[0])
            self.assertIn("--re", chamadas[0])
            self.assertIn("confirmar_nfse", " ".join(chamadas[0]))
            indice = chamadas[0].index("--sharding")
            self.assertEqual(
                chamadas[0][indice:indice + 4],
                ["--sharding", "round-robin", "--shard", "0/8"],
            )

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/emissor.rs": "pub fn confirmar_nfse() {}\n",
                "crates/carimbar/tests/emissor.rs": "#[test]\nfn antigo() { assert!(true); }\n",
            }
            head = {
                "crates/carimbar/tests/emissor.rs": (
                    "#[test]\nfn antigo() { assert!(true); }\n"
                    "#[test]\nfn novo() { funcao_fora_do_piloto(); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alvos = mutantes.alvos_mutacao_dirigida(repo, sha)
            self.assertEqual(alvos, [])
            log = os.path.join(repo, "shard.log")
            chamadas = []
            codigo = mutantes.executar_shard(
                repo,
                "trava.diff",
                "1",
                "30m",
                log,
                runner=lambda *a: chamadas.append(a) or 0,
                base_ref=sha,
            )
            self.assertEqual(codigo, 0)
            self.assertEqual(chamadas, [])
            with open(log, "r", encoding="utf-8") as arquivo:
                self.assertIn("nada a mutar", arquivo.read())
            resultado = mutantes.avaliar_resultado_shard(repo, codigo, "nada a mutar", os.path.join(repo, "x"))
            self.assertTrue(resultado.passou)
            self.assertTrue(resultado.nada_a_mutar)
            self.assertEqual(resultado.mensagem, "nada a mutar")

    def test_mutacao_dirigida_so_toml_usa_exclusoes_antigas_e_novas(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/emissor.rs": (
                    "pub struct Emissor;\n"
                    "impl Emissor { pub fn confirmar_nfse(&mut self) {} }\n"
                ),
                "crates/carimbar/src/journal.rs": (
                    "pub struct Journal;\n"
                    "impl Journal { pub fn reivindicar_envio(&mut self) {} }\n"
                ),
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: antiga\n"
                    "  \"^crates/carimbar/src/journal[.]rs:.*: delete match arm in "
                    "Journal::reivindicar_envio$\",\n"
                    "]\n"
                ),
            }
            head = {
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: nova\n"
                    "  \"^crates/carimbar/src/emissor[.]rs:.*: delete match arm in "
                    "Emissor<'a>::confirmar_nfse$\",\n"
                    "]\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alvos = mutantes.alvos_mutacao_dirigida(repo, sha)
            self.assertEqual(
                alvos,
                [
                    ("crates/carimbar/src/emissor.rs", ["confirmar_nfse"]),
                    ("crates/carimbar/src/journal.rs", ["reivindicar_envio"]),
                ],
            )
            log = os.path.join(repo, "shard.log")
            chamadas = []

            def runner(comando, cwd, log_path):
                chamadas.append(comando)
                return 0

            codigo = mutantes.executar_shard(
                repo, "trava.diff", "1", "30m", log, runner=runner, base_ref=sha
            )
            self.assertEqual(codigo, 0)
            self.assertEqual(len(chamadas), 1)
            comando = " ".join(chamadas[0])
            self.assertIn("--file", chamadas[0])
            self.assertIn("crates/carimbar/src/emissor.rs", chamadas[0])
            self.assertIn("crates/carimbar/src/journal.rs", chamadas[0])
            self.assertIn("confirmar_nfse", comando)
            self.assertIn("reivindicar_envio", comando)

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/emissor.rs": "pub fn confirmar_nfse() {}\n",
                ".cargo/mutants.toml": "exclude_re = []\n",
            }
            head = {
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: ampla\n"
                    "  \"^crates/carimbar/src/emissor[.]rs:.*: delete .*$\",\n"
                    "]\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alvos = mutantes.alvos_mutacao_dirigida(repo, sha)
            self.assertEqual(
                alvos,
                sorted((arquivo, list(nomes)) for arquivo, nomes in mutantes.FUNCOES_PILOTO.items()),
            )
            self.assertTrue(all(alvos))

    def test_consolidar_reprova_shard_ausente(self):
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

    def test_consolidar_8_partes_sucesso_ausencia_e_falha(self):
        with tempfile.TemporaryDirectory() as repo:
            sha = criar_repo(repo, {"README.md": "x\n"})
            artefatos = os.path.join(repo, "artefatos")
            os.makedirs(artefatos)

            def montar(omitido=None, falho=None):
                for shard in range(1, 9):
                    caminho = os.path.join(artefatos, f"mutantes-shard-{shard}.json")
                    if shard == omitido:
                        if os.path.exists(caminho):
                            os.remove(caminho)
                        continue
                    escrever(
                        repo,
                        f"artefatos/mutantes-shard-{shard}.json",
                        json.dumps(
                            {
                                "shard": shard,
                                "status": "falhou" if shard == falho else "ok",
                                "passou": shard != falho,
                                "mensagem": "mutantes missed" if shard == falho else "nada a mutar",
                                "missed": [],
                            }
                        ),
                    )

            montar()
            ok, linhas = mutantes.consolidar(repo, sha, artefatos, "success", [], "")
            self.assertTrue(ok, "\n".join(linhas))

            for omitido in range(5, 9):
                montar(omitido=omitido)
                ok, linhas = mutantes.consolidar(repo, sha, artefatos, "success", [], "")
                self.assertFalse(ok, omitido)
                self.assertIn(f"shard {omitido}/8: sem resultado", "\n".join(linhas))

            for falho in range(5, 9):
                montar(falho=falho)
                ok, linhas = mutantes.consolidar(repo, sha, artefatos, "success", [], "")
                self.assertFalse(ok, falho)
                self.assertIn(f"shard {falho}/8: falhou - mutantes missed", "\n".join(linhas))

    def test_mutacao_dirigida_nao_trata_diff_misto_como_so_testes_ou_config(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/emissor.rs": "pub fn confirmar_nfse() {}\n",
                "scripts/trava/a.py": "x = 1\n",
                ".cargo/mutants.toml": "exclude_re = []\n",
            }
            head = {
                "scripts/trava/a.py": "x = 2\n",
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: nova\n"
                    "  \"^crates/carimbar/src/emissor[.]rs:.*: delete in "
                    "Emissor<'a>::confirmar_nfse$\",\n"
                    "]\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            self.assertFalse(mutantes.diff_so_testes_ou_config(repo, sha))
            self.assertIsNone(mutantes.alvos_mutacao_dirigida(repo, sha))

    def test_fixtures_transcricao_real_cargo_e_cargo_mutants(self):
        raiz = Path(__file__).resolve().parent / "fixtures"
        compilacao = (raiz / "cargo_json_compilacao.txt").read_text(encoding="utf-8")
        import prova_de_vermelho

        erros = prova_de_vermelho.parse_erros_compilacao(compilacao)
        self.assertEqual(len(erros), 1)
        self.assertEqual(erros[0]["mensagem"], "mismatched types")
        self.assertEqual(
            erros[0]["locais"],
            [("crates/carimbar/tests/trava_fixture_compilacao.rs", 3)],
        )
        self.assertNotIn("/workspace", compilacao)
        self.assertIn("trava_fixture_compilacao", compilacao)

        sucesso = (raiz / "cargo_json_sucesso.txt").read_text(encoding="utf-8")
        self.assertEqual(prova_de_vermelho.parse_erros_compilacao(sucesso), [])
        self.assertEqual(
            prova_de_vermelho.interpretar_saida_teste(0, sucesso, "passa"),
            {"tipo": "passed"},
        )
        falha = (raiz / "cargo_test_falha.txt").read_text(encoding="utf-8")
        self.assertEqual(prova_de_vermelho.parse_erros_compilacao(falha), [])
        self.assertEqual(
            prova_de_vermelho.interpretar_saida_teste(101, falha, "falha_assert"),
            {"tipo": "red"},
        )

        transcricao = (raiz / "cargo_mutants_transcricao.txt").read_text(encoding="utf-8")
        self.assertIn("Found 15 mutants to test", transcricao)
        self.assertEqual(transcricao.count("MISSED"), 5)
        self.assertEqual(mutantes.detectar_fase_timeout(transcricao), "mutação")
        with tempfile.TemporaryDirectory() as repo:
            saida = os.path.join(repo, "mutants.out")
            os.makedirs(saida)
            escrever(
                repo,
                "mutants.out/outcomes.json",
                (raiz / "cargo_mutants_outcomes.json").read_text(encoding="utf-8"),
            )
            escrever(
                repo,
                "mutants.out/missed.txt",
                (raiz / "cargo_mutants_missed.txt").read_text(encoding="utf-8"),
            )
            resultado = mutantes.avaliar_resultado_shard(repo, 2, transcricao, saida)
            self.assertFalse(resultado.passou)
            self.assertEqual(
                resultado.missed,
                [
                    "crates/carimbar/src/emissor.rs:667:33: replace != with == in "
                    "Emissor<'a>::confirmar_nfse",
                    "crates/carimbar/src/emissor.rs:672:46: replace != with == in "
                    "Emissor<'a>::confirmar_nfse",
                    "crates/carimbar/src/emissor.rs:680:17: delete match arm "
                    "EstadoOperacao::Autorizada in Emissor<'a>::confirmar_nfse",
                    "crates/carimbar/src/emissor.rs:681:17: delete match arm "
                    "EstadoOperacao::Rejeitada in Emissor<'a>::confirmar_nfse",
                    "crates/carimbar/src/emissor.rs:682:17: delete match arm "
                    "EstadoOperacao::Enviada | EstadoOperacao::Desconhecida in "
                    "Emissor<'a>::confirmar_nfse",
                ],
            )

    def test_fixtures_self_test_ponta_a_ponta(self):
        raiz = Path(__file__).resolve().parent / "fixtures"
        compilacao = (raiz / "cargo_json_compilacao.txt").read_text(encoding="utf-8")
        self.assertIn(
            "could not compile `carimbar` (test \"trava_fixture_compilacao\")",
            compilacao,
        )
        self.assertNotIn("/workspace", compilacao)
        import prova_de_vermelho

        erros = prova_de_vermelho.parse_erros_compilacao(compilacao)
        self.assertEqual(
            erros,
            [
                {
                    "mensagem": "mismatched types",
                    "locais": [
                        ("crates/carimbar/tests/trava_fixture_compilacao.rs", 3)
                    ],
                }
            ],
        )
        self.assertEqual(
            prova_de_vermelho.interpretar_saida_teste(
                101, compilacao, "trava_fixture_compilacao"
            ),
            {"tipo": "compile", "erros": erros},
        )
        sucesso = (raiz / "cargo_json_sucesso.txt").read_text(encoding="utf-8")
        self.assertEqual(prova_de_vermelho.parse_erros_compilacao(sucesso), [])
        self.assertEqual(
            prova_de_vermelho.interpretar_saida_teste(0, sucesso, "passa"),
            {"tipo": "passed"},
        )

        transcricao = (raiz / "cargo_mutants_transcricao.txt").read_text(encoding="utf-8")
        self.assertIn("15 mutants tested in 11m: 5 missed, 9 caught, 1 unviable", transcricao)
        outcomes = (raiz / "cargo_mutants_outcomes.json").read_text(encoding="utf-8")
        dados = json.loads(outcomes)
        self.assertEqual(dados["total_mutants"], 15)
        self.assertEqual(len(dados["outcomes"]), 16)
        self.assertEqual(dados["cargo_mutants_version"], "27.1.0")
        self.assertEqual(dados["missed"], 5)
        with tempfile.TemporaryDirectory() as repo:
            log = os.path.join(repo, "shard.log")
            escrever(repo, "shard.log", transcricao)
            escrever(repo, "mutants.out/outcomes.json", outcomes)
            escrever(
                repo,
                "mutants.out/missed.txt",
                (raiz / "cargo_mutants_missed.txt").read_text(encoding="utf-8"),
            )
            json_saida = os.path.join(repo, "shard.json")
            resumo = os.path.join(repo, "summary.md")
            antigo = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = resumo
            try:
                codigo = mutantes.resultado_shard_cli(
                    repo, "1", log, 2, json_saida, teto="30m"
                )
            finally:
                if antigo is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = antigo
            self.assertEqual(codigo, 1)
            with open(json_saida, "r", encoding="utf-8") as arquivo:
                dados_shard = json.load(arquivo)
            self.assertFalse(dados_shard["passou"])
            self.assertEqual(len(dados_shard["missed"]), 5)
            self.assertIn(
                "crates/carimbar/src/emissor.rs:682:17: delete match arm "
                "EstadoOperacao::Enviada | EstadoOperacao::Desconhecida in "
                "Emissor<'a>::confirmar_nfse",
                dados_shard["missed"],
            )
            with open(resumo, "r", encoding="utf-8") as arquivo:
                self.assertIn("mutantes missed", arquivo.read())


if __name__ == "__main__":
    unittest.main()
