import json
import os
import tempfile
import unittest

import comum
import prova_de_vermelho as pv
from util_teste import criar_repo, escrever


def teste_selecionado(repo, arquivo, funcao, executavel_todas=True, executavel_padrao=True, cfg_not=False):
    crate, alvo = pv.info_caminho_teste(arquivo)
    return pv.TesteSelecionado(
        arquivo=arquivo,
        crate=crate,
        alvo=alvo,
        pacote=crate,
        funcao=funcao,
        executavel_todas=executavel_todas,
        executavel_padrao=executavel_padrao,
        cfg_not_nfe_sha1=cfg_not,
    )


class TestProvaDeVermelho(unittest.TestCase):
    def test_isencao_a_sem_producao_lista_removidos_sem_rodar_base(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn fica() {}\n#[test]\nfn removido() {}\n"
                ),
                "README.md": "a\n",
            }
            head = {
                "crates/carimbar/tests/a.rs": "#[test]\nfn fica() {}\n",
                "README.md": "b\n",
            }
            sha = criar_repo(repo, base, head)
            chamou = []

            def executor(*args, **kwargs):
                chamou.append(True)
                raise AssertionError("nao deveria rodar cargo")

            codigo, linhas = pv.executar_cli(repo, sha, [], "", executor=executor)
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 0)
            self.assertEqual(chamou, [])
            self.assertIn("isento: PR não altera código de produção", texto)
            self.assertIn("removido", texto)
            self.assertIn("VÁLVULAS USADAS", texto)

    def test_isencao_b_rotulo_exige_motivo_nao_vazio(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": "pub fn f() -> i32 { 1 }\n",
                "crates/carimbar/tests/a.rs": "#[test]\nfn t() { assert_eq!(carimbar::f(), 1); }\n",
            }
            head = {
                "crates/carimbar/src/lib.rs": "pub fn f() -> i32 { 2 }\n",
            }
            sha = criar_repo(repo, base, head)

            def executor(*args, **kwargs):
                raise AssertionError("nao deveria rodar cargo na isencao b")

            codigo, linhas = pv.executar_cli(
                repo,
                sha,
                ["sem-vermelho"],
                "Sem vermelho: refatoracao interna\n",
                executor=executor,
            )
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 0)
            self.assertIn("isento: rótulo sem-vermelho: refatoracao interna", texto)
            self.assertIn("rótulo sem-vermelho", texto)

            codigo_ruim, linhas_ruim = pv.executar_cli(
                repo,
                sha,
                ["sem-vermelho"],
                "Sem vermelho:    \n",
                executor=executor,
            )
            self.assertEqual(codigo_ruim, 1)
            self.assertIn("rótulo sem-vermelho exige", "\n".join(linhas_ruim))

            codigo_sem_linha, linhas_sem_linha = pv.executar_cli(
                repo,
                sha,
                ["sem-vermelho"],
                "## O quê\nTexto\n",
                executor=executor,
            )
            self.assertEqual(codigo_sem_linha, 1)
            self.assertIn(
                "rótulo sem-vermelho exige",
                "\n".join(linhas_sem_linha),
            )

    def test_nenhum_teste_prova_mudanca(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": "pub fn f() -> i32 { 1 }\n",
                "crates/carimbar/tests/a.rs": "#[test]\nfn t() { assert_eq!(carimbar::f(), 1); }\n",
            }
            head = {
                "crates/carimbar/src/lib.rs": "pub fn f() -> i32 { 2 }\n",
            }
            sha = criar_repo(repo, base, head)
            codigo, linhas = pv.executar_cli(repo, sha, [], "")
            self.assertEqual(codigo, 1)
            self.assertIn("nenhum teste prova a mudança", "\n".join(linhas))

    def test_atribui_erro_corpo_teste_helper_indireto_e_modulo(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "use modulo::inexistente;\n"
                "fn h2() { let x: i32 = \"erro\"; }\n"
                "fn h1() { h2(); }\n"
                "#[test]\n"
                "fn t_ajuda() { h1(); }\n"
                "#[test]\n"
                "fn t_outro() { assert!(true); }\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            f_ajuda = next(f for f in funcoes if f.nome_completo == "t_ajuda")
            f_outro = next(f for f in funcoes if f.nome_completo == "t_outro")
            selecionados = [
                teste_selecionado(worktree, arquivo, f_ajuda),
                teste_selecionado(worktree, arquivo, f_outro),
            ]
            linha_h2 = texto[:texto.index("let x")].count("\n") + 1
            atribuidos, nao_atrib = pv.atribuir_erros_compilacao(
                worktree,
                [{"locais": [(arquivo, linha_h2)]}],
                selecionados,
            )
            self.assertIn(selecionados[0].chave, atribuidos)
            self.assertNotIn(selecionados[1].chave, atribuidos)
            self.assertEqual(nao_atrib, [])

            corpo_outro = texto[:texto.index('assert!(true)')].count("\n") + 1
            atribuidos, nao_atrib = pv.atribuir_erros_compilacao(
                worktree,
                [{"locais": [(arquivo, corpo_outro)]}],
                selecionados,
            )
            self.assertIn(selecionados[1].chave, atribuidos)
            self.assertNotIn(selecionados[0].chave, atribuidos)
            self.assertEqual(nao_atrib, [])

            atribuidos, nao_atrib = pv.atribuir_erros_compilacao(
                worktree,
                [{"locais": [(arquivo, 1)]}],
                selecionados,
            )
            self.assertEqual(atribuidos, {})
            self.assertEqual(nao_atrib, [f"{arquivo}:1"])

    def test_segunda_passada_remove_compilacao_e_roda_restante(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "fn aux_novo() { funcao_inexistente(); }\n"
                "#[test]\n"
                "fn novo() { aux_novo(); }\n"
                "#[test]\n"
                "fn resto() { assert_eq!(1, 2); }\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            selecionados = [
                teste_selecionado(worktree, arquivo, next(f for f in funcoes if f.nome_completo == "novo")),
                teste_selecionado(worktree, arquivo, next(f for f in funcoes if f.nome_completo == "resto")),
            ]
            chamadas = []

            def executor(wt, pacote, alvo, nome, todas_features):
                chamadas.append(nome)
                with open(os.path.join(wt, arquivo), "r", encoding="utf-8") as arquivo_aberto:
                    atual = arquivo_aberto.read()
                if "funcao_inexistente" in atual:
                    linha = atual[:atual.index("funcao_inexistente")].count("\n") + 1
                    mensagem = {
                        "reason": "compiler-message",
                        "message": {
                            "level": "error",
                            "message": "cannot find function",
                            "spans": [
                                {
                                    "file_name": arquivo,
                                    "line_start": linha,
                                    "is_primary": True,
                                }
                            ],
                        },
                    }
                    sumario = {
                        "reason": "compiler-message",
                        "message": {
                            "level": "error",
                            "code": None,
                            "spans": [],
                            "message": "aborting due to 1 previous error",
                        },
                    }
                    build_falhou = {"reason": "build-finished", "success": False}
                    return pv.ResultadoCargo(
                        101,
                        "\n".join(
                            [
                                json.dumps(mensagem),
                                json.dumps(sumario),
                                json.dumps(build_falhou),
                            ]
                        ),
                    )
                if nome == "resto":
                    return pv.ResultadoCargo(101, "test resto ... FAILED\n")
                return pv.ResultadoCargo(0, f"test {nome} ... ok\n")

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executor)
            por_nome = {t.nome_completo: (veredito, ok) for t, veredito, ok in vereditos}
            self.assertEqual(por_nome["novo"][1], True)
            self.assertIn("erro de compilação", por_nome["novo"][0])
            self.assertEqual(por_nome["resto"], ("vermelho: resto", True))
            self.assertGreaterEqual(len(chamadas), 2)
            self.assertEqual(chamadas.count("resto"), 1)
            with open(os.path.join(worktree, arquivo), "r", encoding="utf-8") as arquivo_aberto:
                atual = arquivo_aberto.read()
            self.assertNotIn("funcao_inexistente", atual)
            self.assertIn("fn resto", atual)

    def test_segunda_passada_mista_compile_com_sumario_e_red_por_assertion(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "fn aux_novo() { funcao_inexistente(); }\n"
                "#[test]\n"
                "fn novo() { aux_novo(); }\n"
                "#[test]\n"
                "fn resto() { assert_eq!(1, 2); }\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            selecionados = [
                teste_selecionado(worktree, arquivo, next(f for f in funcoes if f.nome_completo == "novo")),
                teste_selecionado(worktree, arquivo, next(f for f in funcoes if f.nome_completo == "resto")),
            ]
            chamadas = []

            def executor(wt, pacote, alvo, nome, todas_features):
                chamadas.append(nome)
                with open(os.path.join(wt, arquivo), "r", encoding="utf-8") as arquivo_aberto:
                    atual = arquivo_aberto.read()
                if "funcao_inexistente" in atual:
                    linha = atual[:atual.index("funcao_inexistente")].count("\n") + 1
                    mensagem = {
                        "reason": "compiler-message",
                        "message": {
                            "level": "error",
                            "message": "cannot find function",
                            "spans": [
                                {
                                    "file_name": arquivo,
                                    "line_start": linha,
                                    "is_primary": True,
                                }
                            ],
                        },
                    }
                    sumario = {
                        "reason": "compiler-message",
                        "message": {
                            "level": "error",
                            "code": None,
                            "spans": [],
                            "message": "aborting due to 1 previous error",
                        },
                    }
                    build_falhou = {"reason": "build-finished", "success": False}
                    return pv.ResultadoCargo(
                        101,
                        "\n".join(
                            [
                                json.dumps(mensagem),
                                json.dumps(sumario),
                                json.dumps(build_falhou),
                            ]
                        ),
                    )
                if nome == "resto":
                    return pv.ResultadoCargo(101, "test resto ... FAILED\n")
                return pv.ResultadoCargo(0, f"test {nome} ... ok\n")

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executor)
            por_nome = {t.nome_completo: (veredito, ok) for t, veredito, ok in vereditos}
            self.assertEqual(por_nome["novo"][1], True)
            self.assertIn("erro de compilação em", por_nome["novo"][0])
            self.assertEqual(por_nome["resto"], ("vermelho: resto", True))
            self.assertEqual(chamadas, ["novo", "resto"])
            self.assertNotIn("unattributable", str(vereditos))

    def test_build_finished_false_sem_compiler_message_devolve_erro_compilacao(self):
        saida = json.dumps({"reason": "build-finished", "success": False})
        self.assertEqual(
            pv.parse_erros_compilacao(saida),
            [{"mensagem": "falha de compilação", "locais": []}],
        )

    def test_modulo_nao_atribuivel_reprova_restante(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "use crate::nao_existe;\n"
                "#[test]\n"
                "fn t1() { assert!(true); }\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            selecionados = [
                teste_selecionado(worktree, arquivo, next(f for f in funcoes if f.nome_completo == "t1"))
            ]

            def executor(*args, **kwargs):
                mensagem = {
                    "reason": "compiler-message",
                    "message": {
                        "level": "error",
                        "message": "unresolved import",
                        "spans": [
                            {
                                "file_name": arquivo,
                                "line_start": 1,
                                "is_primary": True,
                            }
                        ],
                    },
                }
                return pv.ResultadoCargo(101, json.dumps(mensagem))

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executor)
            self.assertEqual(len(vereditos), 1)
            _, veredito, ok = vereditos[0]
            self.assertEqual(ok, False)
            self.assertEqual(veredito, f"vermelho não atribuível: {arquivo}:1")

    def test_timeout_124_e_testes_ausentes_ou_ignorados(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "#[test]\nfn travou() {}\n"
                "#[test]\nfn ignorado() {}\n"
                "#[test]\nfn ausente() {}\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            por_nome = {f.nome_completo: f for f in funcoes}
            selecionados = [
                teste_selecionado(worktree, arquivo, por_nome["travou"]),
                teste_selecionado(worktree, arquivo, por_nome["ignorado"]),
                teste_selecionado(worktree, arquivo, por_nome["ausente"]),
            ]

            def executor(wt, pacote, alvo, nome, todas_features):
                if nome == "travou":
                    return pv.ResultadoCargo(124, "")
                if nome == "ignorado":
                    return pv.ResultadoCargo(0, "test ignorado ... ignored\n")
                return pv.ResultadoCargo(0, "running 0 tests\ntest result: ok. 0 passed\n")

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executor)
            por_nome_veredito = {t.nome_completo: (v, ok) for t, v, ok in vereditos}
            self.assertIn("teste travou na base", por_nome_veredito["travou"][0])
            self.assertIn("timeout 10m", por_nome_veredito["travou"][0])
            self.assertNotIn("diff grande demais", por_nome_veredito["travou"][0])
            self.assertEqual(por_nome_veredito["travou"][1], False)
            self.assertEqual(por_nome_veredito["ignorado"][1], False)
            self.assertIn("passou na base: ignorado", por_nome_veredito["ignorado"][0])
            self.assertEqual(por_nome_veredito["ausente"][1], False)
            self.assertIn("passou na base: ausente", por_nome_veredito["ausente"][0])

    def test_transcricao_cargo_json_falha_por_assertion_e_panic(self):
        build_ok = {"reason": "build-finished", "success": True}
        falha_assertion = "\n".join(
            [
                json.dumps(build_ok),
                "running 1 test",
                "test foo ... FAILED",
                "",
                "failures:",
                "",
                "---- foo stdout ----",
                "thread 'foo' panicked at crates/carimbar/tests/foo.rs:10:5:",
                "assertion `left == right` failed",
                "  left: 1",
                " right: 2",
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
                "",
                "failures:",
                "    foo",
                "",
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
                "",
                "error: test failed, to rerun pass `-p carimbar --test foo`",
            ]
        )
        self.assertEqual(pv.parse_erros_compilacao(falha_assertion), [])
        self.assertEqual(pv.interpretar_saida_teste(101, falha_assertion, "foo"), {"tipo": "red"})

        falha_panic = "\n".join(
            [
                json.dumps(build_ok),
                "running 1 test",
                "test bar ... FAILED",
                "",
                "failures:",
                "",
                "---- bar stdout ----",
                "thread 'bar' panicked at crates/carimbar/tests/foo.rs:20:9:",
                "panic explicito",
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
                "",
                "failures:",
                "    bar",
                "",
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
                "",
                "error: test failed, to rerun pass `-p carimbar --test foo`",
            ]
        )
        self.assertEqual(pv.parse_erros_compilacao(falha_panic), [])
        self.assertEqual(pv.interpretar_saida_teste(101, falha_panic, "bar"), {"tipo": "red"})
        self.assertEqual(
            pv.parse_erros_compilacao("error: test failed, to rerun pass `-p carimbar --test foo`\n"),
            [],
        )

    def test_transcricao_cargo_json_erro_compilacao_real(self):
        mensagem = {
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "mismatched types",
                "spans": [
                    {
                        "file_name": "crates/carimbar/tests/foo.rs",
                        "line_start": 12,
                        "is_primary": True,
                    }
                ],
            },
        }
        build_falhou = {"reason": "build-finished", "success": False}
        sumario = {
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "code": None,
                "spans": [],
                "message": "aborting due to 1 previous error",
            },
        }
        saida = "\n".join(
            [
                json.dumps({"reason": "compiler-artifact", "success": True}),
                json.dumps(mensagem),
                json.dumps(sumario),
                json.dumps(build_falhou),
                "error: could not compile `carimbar` (test \"foo\") due to 1 previous error",
            ]
        )
        esperado = {
            "tipo": "compile",
            "erros": [
                {
                    "mensagem": "mismatched types",
                    "locais": [("crates/carimbar/tests/foo.rs", 12)],
                }
            ],
        }
        self.assertEqual(pv.interpretar_saida_teste(101, saida, "foo"), esperado)
        self.assertEqual(pv.parse_erros_compilacao(saida), esperado["erros"])

        fallback = "error[E0425]: cannot find value `x` in this scope\n --> crates/carimbar/tests/foo.rs:3:5\n"
        self.assertEqual(
            pv.parse_erros_compilacao(fallback),
            [
                {
                    "mensagem": "error[E0425]: cannot find value `x` in this scope",
                    "locais": [("crates/carimbar/tests/foo.rs", 3)],
                }
            ],
        )

    def test_transcricao_cargo_json_ignorado_e_ausente(self):
        build_ok = {"reason": "build-finished", "success": True}
        ignorado = "\n".join(
            [
                json.dumps(build_ok),
                "running 1 test",
                "test foo ... ignored",
                "",
                "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            ]
        )
        self.assertEqual(pv.interpretar_saida_teste(0, ignorado, "foo"), {"tipo": "ignored"})
        ausente = "\n".join(
            [
                json.dumps(build_ok),
                "running 0 tests",
                "",
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            ]
        )
        self.assertEqual(pv.interpretar_saida_teste(0, ausente, "foo"), {"tipo": "absent"})

    def test_rodar_prova_na_base_falha_assertion_e_panic_fecha_red(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = (
                "#[test]\n"
                "fn falha_assert() { assert_eq!(1, 2); }\n"
                "#[test]\n"
                "fn falha_panic() { panic!(\"falhou\"); }\n"
            )
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            por_nome = {f.nome_completo: f for f in funcoes}
            selecionados = [
                teste_selecionado(worktree, arquivo, por_nome["falha_assert"]),
                teste_selecionado(worktree, arquivo, por_nome["falha_panic"]),
            ]

            def executar(wt, pacote, alvo, nome, todas_features):
                build_ok = json.dumps({"reason": "build-finished", "success": True})
                if nome == "falha_assert":
                    saida = "\n".join(
                        [
                            build_ok,
                            f"running 1 test\ntest {nome} ... FAILED",
                            "thread 'falha_assert' panicked at crates/carimbar/tests/t.rs:2:27:\nassertion `left == right` failed",
                            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out",
                            "error: test failed, to rerun pass `-p carimbar --test t`",
                        ]
                    )
                    return pv.ResultadoCargo(101, saida)
                saida = "\n".join(
                    [
                        build_ok,
                        f"running 1 test\ntest {nome} ... FAILED",
                        "thread 'falha_panic' panicked at crates/carimbar/tests/t.rs:4:27:\nfalhou",
                        "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out",
                        "error: test failed, to rerun pass `-p carimbar --test t`",
                    ]
                )
                return pv.ResultadoCargo(101, saida)

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executar)
            por_nome_veredito = {t.nome_completo: (v, ok) for t, v, ok in vereditos}
            self.assertEqual(por_nome_veredito["falha_assert"], ("vermelho: falha_assert", True))
            self.assertEqual(por_nome_veredito["falha_panic"], ("vermelho: falha_panic", True))

    def test_nao_executavel_quando_cfg_exclui_em_todas_as_passadas(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/t.rs"
            texto = "#[test]\n#[ignore]\nfn sempre_ignorado() {}\n"
            escrever(worktree, arquivo, texto)
            funcao = comum.analisar_arquivo_rust(texto, arquivo)[0]
            selecionado = teste_selecionado(
                worktree,
                arquivo,
                funcao,
                executavel_todas=False,
                executavel_padrao=False,
            )
            vereditos = pv.rodar_prova_na_base(worktree, [selecionado], executor=lambda *a, **k: None)
            self.assertEqual(
                vereditos[0][1],
                "não executável aqui: sempre_ignorado",
            )
            self.assertFalse(vereditos[0][2])

    def test_timeout_ou_testes_nao_executaveis_reprovam_prova_de_vermelho(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 1 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 2 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 2); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)

            def executor_timeout(wt, pacote, alvo, nome, todas_features):
                return pv.ResultadoCargo(124, "")

            codigo, linhas = pv.executar_cli(
                repo, sha, [], "", executor=executor_timeout
            )
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 1)
            self.assertIn("teste travou na base", texto)

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 1 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[cfg(feature = \"indisponivel\")]\n"
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 2 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[cfg(feature = \"indisponivel\")]\n"
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 2); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)

            def executor_nao_chama(*args, **kwargs):
                raise AssertionError("teste não executável não pode rodar cargo")

            codigo2, linhas2 = pv.executar_cli(
                repo, sha, [], "", executor=executor_nao_chama
            )
            texto2 = "\n".join(linhas2)
            self.assertEqual(codigo2, 1)
            self.assertIn("não executável aqui", texto2)

    def test_chave_de_funcao_inclui_cfg_para_nao_colidir(self):
        base = """\
#[cfg(feature = "a")]
#[test]
fn igual() { assert_eq!(1, 1); }
#[cfg(feature = "b")]
#[test]
fn igual() { assert_eq!(2, 2); }
"""
        head = """\
#[cfg(feature = "a")]
#[test]
fn igual() { assert_eq!(1, 2); }
#[cfg(feature = "b")]
#[test]
fn igual() { assert_eq!(2, 2); }
"""
        funcoes_base = comum.analisar_arquivo_rust(base, "crates/carimbar/tests/a.rs")
        self.assertEqual(len({f.chave for f in funcoes_base}), 2)
        selecionados = pv.selecionar_testes_de_mapas(
            {"crates/carimbar/tests/a.rs": base},
            {"crates/carimbar/tests/a.rs": head},
        )
        self.assertEqual(len(selecionados), 1)
        self.assertIn('"a"', selecionados[0][1].cfgs[0])
        selecionados_iguais = pv.selecionar_testes_de_mapas(
            {"crates/carimbar/tests/a.rs": base},
            {"crates/carimbar/tests/a.rs": base},
        )
        self.assertEqual(selecionados_iguais, [])
        chaves = [f.chave for f in comum.analisar_arquivo_rust(base, "crates/carimbar/tests/a.rs")]
        self.assertEqual(len(chaves), len(set(chaves)))

    def test_atribuicao_de_teste_por_funcao_alterada(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 1 }\n"
                    "pub fn b() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 1 } }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 1); }\n"
                    "#[test]\nfn tb() { assert_eq!(carimbar::b(), 1); }\n"
                ),
            }
            head_ok = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 2 }\n"
                    "pub fn b() -> i32 { 2 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 1 } }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 2); }\n"
                    "#[test]\nfn tb() { assert_eq!(carimbar::b(), 2); }\n"
                ),
            }
            sha_ok = criar_repo(repo, base, head_ok)
            alteradas, removidas, exemptas = pv.funcoes_producao_alteradas(repo, sha_ok)
            self.assertEqual({f.nome for f in alteradas}, {"a", "b"})
            self.assertEqual(removidas, [])
            self.assertEqual(exemptas, [])
            selecionados = pv.selecionar_testes(repo, sha_ok)
            faltando, _ = pv.atribuir_funcoes_a_testes(repo, alteradas, selecionados)
            self.assertEqual(faltando, [])

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 1 }\npub fn b() -> i32 { 1 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 1); }\n"
                    "#[test]\nfn tb() { assert_eq!(carimbar::b(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": "pub fn a() -> i32 { 2 }\npub fn b() -> i32 { 2 }\n",
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 2); }\n"
                    "#[test]\nfn tb() { assert_eq!(carimbar::b(), 1); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alteradas, _, _ = pv.funcoes_producao_alteradas(repo, sha)
            selecionados = pv.selecionar_testes(repo, sha)
            faltando, _ = pv.atribuir_funcoes_a_testes(repo, alteradas, selecionados)
            self.assertEqual([f.nome for f in faltando], ["b"])

            def executor(*args, **kwargs):
                raise AssertionError("nao deveria rodar cargo com funcao sem teste")

            codigo, linhas = pv.executar_cli(repo, sha, [], "", executor=executor)
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 1)
            self.assertIn("funções de produção sem teste selecionado", texto)
            self.assertIn("b", texto)

    def test_atribuicao_liga_por_nome_qualificado_arquivo_cfg_e_chamada_indireta(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/a.rs": (
                    "pub fn entrada() -> i32 { alvo() }\n"
                    "pub fn alvo() -> i32 { 1 }\n"
                ),
                "crates/carimbar/src/b.rs": "pub fn alvo() -> i32 { 1 }\n",
                "crates/carimbar/tests/t.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a::entrada(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/a.rs": (
                    "pub fn entrada() -> i32 { alvo() }\n"
                    "pub fn alvo() -> i32 { 2 }\n"
                ),
                "crates/carimbar/src/b.rs": "pub fn alvo() -> i32 { 2 }\n",
                "crates/carimbar/tests/t.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a::entrada(), 2); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alteradas, _, _ = pv.funcoes_producao_alteradas(repo, sha)
            selecionados = pv.selecionar_testes(repo, sha)
            faltando, cobertura = pv.atribuir_funcoes_a_testes(
                repo, alteradas, selecionados
            )
            self.assertEqual(
                [f.arquivo for f in faltando],
                ["crates/carimbar/src/b.rs"],
            )
            coberto = [
                chave
                for chave, testes in cobertura.items()
                if testes and chave[0] == "crates/carimbar/src/a.rs"
            ]
            self.assertEqual(len(coberto), 1)

            def executor(*args, **kwargs):
                raise AssertionError("nao deve rodar cargo com funcao sem prova")

            codigo, linhas = pv.executar_cli(repo, sha, [], "", executor=executor)
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 1)
            self.assertIn("funções de produção sem teste selecionado", texto)
            self.assertIn("crates/carimbar/src/b.rs::alvo", texto)

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/a.rs": (
                    "pub fn alvo() -> i32 { 1 }\n"
                    "#[cfg(feature = \"x\")]\n"
                    "pub fn variante() -> i32 { 1 }\n"
                    "#[cfg(not(feature = \"x\"))]\n"
                    "pub fn variante() -> i32 { 1 }\n"
                ),
                "crates/carimbar/tests/t.rs": (
                    "#[cfg(feature = \"x\")]\n#[test]\n"
                    "fn t_variante() { assert_eq!(carimbar::a::variante(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/a.rs": (
                    "pub fn alvo() -> i32 { 1 }\n"
                    "#[cfg(feature = \"x\")]\n"
                    "pub fn variante() -> i32 { 2 }\n"
                    "#[cfg(not(feature = \"x\"))]\n"
                    "pub fn variante() -> i32 { 2 }\n"
                ),
                "crates/carimbar/tests/t.rs": (
                    "#[cfg(feature = \"x\")]\n#[test]\n"
                    "fn t_variante() { assert_eq!(carimbar::a::variante(), 2); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alteradas, _, _ = pv.funcoes_producao_alteradas(repo, sha)
            self.assertEqual(len(alteradas), 2)
            self.assertEqual(len({f.chave for f in alteradas}), 2)
            selecionados = pv.selecionar_testes(repo, sha)
            faltando, cobertura = pv.atribuir_funcoes_a_testes(
                repo, alteradas, selecionados
            )
            self.assertEqual(len(faltando), 1)
            self.assertIn("feature", str(faltando[0].cfgs))
            cobertos = [
                chave for chave, testes in cobertura.items() if testes
            ]
            self.assertEqual(len(cobertos), 1)

    def test_funcao_removida_e_helper_cfg_test_sao_isentos(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 1 }\n"
                    "pub fn removida() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 1 } }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 1); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 2 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 2 } }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert_eq!(carimbar::a(), 2); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alteradas, removidas, exemptas = pv.funcoes_producao_alteradas(repo, sha)
            self.assertEqual([f.nome for f in alteradas], ["a"])
            self.assertEqual([f.nome for f in removidas], ["removida"])
            self.assertEqual([f.nome for f in exemptas], ["aux"])

        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 1 } }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": (
                    "pub fn a() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 2 } }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            codigo, linhas = pv.executar_cli(repo, sha, [], "")
            self.assertEqual(codigo, 0)
            self.assertIn("isento: PR não altera função de produção", "\n".join(linhas))

    def test_isencao_de_funcao_removida_reprova_mudanca_fora_de_funcao(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "pub const LIMITE: u32 = 10;\n"
                    "pub struct Alvo { pub campo: u32 }\n"
                    "pub static TOTAL: u32 = 1;\n"
                    "pub fn removida() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 1 } }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": (
                    "pub const LIMITE: u32 = 10;\n"
                    "pub struct Alvo { pub campo: u32 }\n"
                    "pub static TOTAL: u32 = 1;\n"
                    "#[cfg(test)]\n"
                    "mod testes { fn aux() -> i32 { 2 } }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            codigo, linhas = pv.executar_cli(repo, sha, [], "")
            self.assertEqual(codigo, 0)
            self.assertIn("isento: PR não altera função de produção", "\n".join(linhas))

        mudancas = (
            ("pub const LIMITE: u32 = 10;", "pub const LIMITE: u32 = 9999;"),
            (
                "pub struct Alvo { pub campo: u32 }",
                "pub struct Alvo { pub campo: u64 }",
            ),
            ("pub static TOTAL: u32 = 1;", "pub static TOTAL: u32 = 2;"),
        )
        for antes, depois in mudancas:
            with self.subTest(depois=depois), tempfile.TemporaryDirectory() as repo:
                base = {
                    "crates/carimbar/src/lib.rs": (
                        "pub const LIMITE: u32 = 10;\n"
                        "pub struct Alvo { pub campo: u32 }\n"
                        "pub static TOTAL: u32 = 1;\n"
                        "pub fn removida() -> i32 { 1 }\n"
                        "#[cfg(test)]\n"
                        "mod testes { fn aux() -> i32 { 1 } }\n"
                    ),
                }
                head = {
                    "crates/carimbar/src/lib.rs": (
                        "pub const LIMITE: u32 = 10;\n"
                        "pub struct Alvo { pub campo: u32 }\n"
                        "pub static TOTAL: u32 = 1;\n"
                        "#[cfg(test)]\n"
                        "mod testes { fn aux() -> i32 { 2 } }\n"
                    ).replace(antes, depois),
                }
                sha = criar_repo(repo, base, head)
                codigo, linhas = pv.executar_cli(repo, sha, [], "")
                texto = "\n".join(linhas)
                self.assertEqual(codigo, 1)
                self.assertNotIn("isento: PR não altera função de produção", texto)

    def test_executar_cargo_na_base_decodifica_saida_invalida_com_replace(self):
        with tempfile.TemporaryDirectory() as worktree:
            bin_dir = os.path.join(worktree, "bin")
            os.makedirs(bin_dir)
            cargo = os.path.join(bin_dir, "cargo")
            escrever(
                worktree,
                "bin/cargo",
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sys.stdout.buffer.write(b'test foo ... FAILED\\n\\xff\\n')\n"
                "sys.exit(101)\n",
            )
            os.chmod(cargo, 0o755)
            antigo = os.environ.get("PATH", "")
            os.environ["PATH"] = bin_dir + os.pathsep + antigo
            try:
                resultado = pv.executar_cargo_na_base(worktree, "carimbar", "foo", "foo", True)
            finally:
                os.environ["PATH"] = antigo
            self.assertEqual(resultado.codigo, 101)
            self.assertIn("test foo ... FAILED", resultado.saida)
            self.assertIn("\ufffd", resultado.saida)

    def test_cfg_so_isenta_quando_exclui_funcao_de_producao(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "#[cfg(not(test))]\n"
                    "pub fn producao_not() -> i32 { 1 }\n"
                    "#[cfg(any(test, unix))]\n"
                    "pub fn producao_any() -> i32 { 1 }\n"
                    "#[cfg(all(test, unix))]\n"
                    "pub fn so_teste_all() -> i32 { 1 }\n"
                    "#[cfg(test)]\n"
                    "pub fn so_teste() -> i32 { 1 }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert!(true); }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": (
                    "#[cfg(not(test))]\n"
                    "pub fn producao_not() -> i32 { 2 }\n"
                    "#[cfg(any(test, unix))]\n"
                    "pub fn producao_any() -> i32 { 2 }\n"
                    "#[cfg(all(test, unix))]\n"
                    "pub fn so_teste_all() -> i32 { 2 }\n"
                    "#[cfg(test)]\n"
                    "pub fn so_teste() -> i32 { 2 }\n"
                ),
                "crates/carimbar/tests/a.rs": (
                    "#[test]\nfn ta() { assert!(false); }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            alteradas, removidas, exemptas = pv.funcoes_producao_alteradas(repo, sha)
            self.assertEqual(
                {f.nome for f in alteradas},
                {"producao_not", "producao_any"},
            )
            self.assertEqual(removidas, [])
            self.assertEqual(
                {f.nome for f in exemptas},
                {"so_teste_all", "so_teste"},
            )

            def executor(*args, **kwargs):
                raise AssertionError("não deve rodar cargo sem teste novo")

            codigo, linhas = pv.executar_cli(repo, sha, [], "", executor=executor)
            texto = "\n".join(linhas)
            self.assertEqual(codigo, 1)
            self.assertIn("funções de produção sem teste selecionado", texto)
            self.assertIn("producao_not", texto)
            self.assertIn("producao_any", texto)

    def test_propriedade_pn_reprova_panico_de_outra_propriedade(self):
        with tempfile.TemporaryDirectory() as worktree:
            arquivo = "crates/carimbar/tests/prop.rs"
            texto = "#[test]\nfn p1_foo() { assert!(true); }\n#[test]\nfn p2_bar() { assert!(true); }\n"
            escrever(worktree, arquivo, texto)
            funcoes = comum.analisar_arquivo_rust(texto, arquivo)
            por_nome = {f.nome_completo: f for f in funcoes}
            selecionados = [
                teste_selecionado(worktree, arquivo, por_nome["p1_foo"]),
                teste_selecionado(worktree, arquivo, por_nome["p2_bar"]),
            ]

            def saida_falha(nome, prefixo):
                return "\n".join(
                    [
                        json.dumps({"reason": "build-finished", "success": True}),
                        "running 1 test",
                        f"test {nome} ... FAILED",
                        "",
                        "failures:",
                        "",
                        f"---- {nome} stdout ----",
                        f"thread '{nome}' panicked at crates/carimbar/tests/prop.rs:1:1:",
                        f"{prefixo}: invariante quebrou",
                        "",
                        "failures:",
                        f"    {nome}",
                        "",
                        "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
                    ]
                )

            self.assertEqual(
                pv.interpretar_saida_teste(101, saida_falha("p1_foo", "P2"), "p1_foo"),
                {"tipo": "red_outra_propriedade", "esperado": 1, "encontrado": 2},
            )
            self.assertEqual(
                pv.interpretar_saida_teste(101, saida_falha("p1_foo", "P1"), "p1_foo"),
                {"tipo": "red"},
            )
            self.assertEqual(
                pv.interpretar_saida_teste(101, saida_falha("p2_bar", "P2"), "p2_bar"),
                {"tipo": "red"},
            )

            def executor(wt, pacote, alvo, nome, todas_features):
                if nome == "p1_foo":
                    return pv.ResultadoCargo(101, saida_falha("p1_foo", "P2"))
                return pv.ResultadoCargo(101, saida_falha("p2_bar", "P2"))

            vereditos = pv.rodar_prova_na_base(worktree, selecionados, executor=executor)
            por_nome_veredito = {t.nome_completo: (v, ok) for t, v, ok in vereditos}
            self.assertFalse(por_nome_veredito["p1_foo"][1])
            self.assertIn("outra propriedade", por_nome_veredito["p1_foo"][0])
            self.assertIn("P2", por_nome_veredito["p1_foo"][0])
            self.assertEqual(por_nome_veredito["p2_bar"], ("vermelho: p2_bar", True))

    def test_isencao_de_funcao_removida_inclui_atributos_e_doc_comments(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    "#![allow(dead_code)]\n"
                    "pub const LIMITE: u32 = 10;\n"
                    "/// Documentacao da funcao removida.\n"
                    "/** Bloco de doc adicional. */\n"
                    "#[cfg(feature = \"extra\")]\n"
                    "#[allow(\n"
                    "    clippy::too_many_arguments,\n"
                    "    unused_variables,\n"
                    ")]\n"
                    "pub fn removida() -> i32 { 1 }\n"
                    "pub fn mantida() -> i32 { 2 }\n"
                ),
            }
            head = {
                "crates/carimbar/src/lib.rs": (
                    "#![allow(dead_code)]\n"
                    "pub const LIMITE: u32 = 10;\n"
                    "pub fn mantida() -> i32 { 2 }\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            codigo, linhas = pv.executar_cli(repo, sha, [], "")
            self.assertEqual(codigo, 0, linhas)
            self.assertIn("isento: PR não altera função de produção", "\n".join(linhas))


if __name__ == "__main__":
    unittest.main()
