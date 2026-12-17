import os
import tempfile
import unittest

import comum
import prova_de_vermelho
from util_teste import criar_repo, escrever, git


class TestComum(unittest.TestCase):
    def test_tokens_ignoram_espacos_e_comentarios(self):
        original = "fn f() { let x = 1 + 2; }"
        comentado = "fn f(){\n  // linha\n  let x = 1 /* a /* b */ c */ + 2 ;\n}"
        diferente = "fn f(){ let x = 1 + 3; }"
        f1 = comum.analisar_arquivo_rust(original, "a.rs")[0]
        f2 = comum.analisar_arquivo_rust(comentado, "a.rs")[0]
        f3 = comum.analisar_arquivo_rust(diferente, "a.rs")[0]
        self.assertEqual(f1.corpo_tokens, f2.corpo_tokens)
        self.assertNotEqual(f1.corpo_tokens, f3.corpo_tokens)

    def test_seleciona_testes_normais_e_proptest(self):
        base = """\
#[test]
fn igual() { assert_eq!(1, 1); }
#[test]
fn corpo_muda() { assert_eq!(1, 1); }
mod interno {
    #[test]
    fn nao_muda() {}
}
proptest! {
    #[test]
    #[cfg(feature = "x")]
    #[ignore]
    fn propriedade(v in 0..10) { assert!(v < 20); }
}
"""
        head = """\
#[test]
fn igual() {
    // so comentario e espaco
    assert_eq!(1, 1);
}
#[test]
fn corpo_muda() { assert_eq!(1, 2); }
#[test]
fn novo() {}
mod interno {
    #[test]
    fn nao_muda() {}
}
proptest! {
    #[test]
    #[cfg(feature = "x")]
    #[ignore]
    fn propriedade(v in 0..10) { assert!(v < 30); }
}
"""
        selecionados = prova_de_vermelho.selecionar_testes_de_mapas(
            {"crates/carimbar/tests/a.rs": base},
            {"crates/carimbar/tests/a.rs": head},
        )
        nomes = {funcao.nome_completo for _, funcao in selecionados}
        self.assertEqual(nomes, {"corpo_muda", "novo", "propriedade"})
        funcoes = comum.analisar_arquivo_rust(head, "crates/carimbar/tests/a.rs")
        prop = next(f for f in funcoes if f.nome_completo == "propriedade")
        self.assertTrue(prop.eh_teste)
        self.assertTrue(prop.ignorada)
        self.assertTrue(prop.dentro_proptest)
        self.assertTrue(comum.contem_cfg_not_nfe_sha1(prop) is False)

    def test_selecao_git_ignora_src_e_conta_removidos(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/tests/foo.rs": (
                    "#[test]\nfn muda() { assert_eq!(1, 1); }\n"
                    "#[test]\nfn so_comentario() { assert_eq!(2, 2); }\n"
                    "#[test]\nfn removido() {}\n"
                ),
                "crates/carimbar/src/lib.rs": "pub fn f() -> i32 { 1 }\n",
            }
            head = {
                "crates/carimbar/tests/foo.rs": (
                    "#[test]\nfn muda() { assert_eq!(1, 2); }\n"
                    "#[test]\nfn so_comentario() {\n /* x */ assert_eq!(2, 2);\n}\n"
                    "#[test]\nfn adicionado() {}\n"
                ),
                "crates/carimbar/src/lib.rs": (
                    "pub fn f() -> i32 { 1 }\n#[test]\nfn em_src() {}\n"
                ),
            }
            sha = criar_repo(repo, base, head)
            selecionados = prova_de_vermelho.selecionar_testes(repo, sha)
            nomes = {t.nome_completo for t in selecionados}
            self.assertEqual(nomes, {"muda", "adicionado"})
            removidos = prova_de_vermelho.testes_removidos(repo, sha)
            self.assertTrue(any("removido" in r for r in removidos))

    def test_producao_inclui_include_bytes_str_raizes_cargo_e_exclui_py(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                "crates/carimbar/src/lib.rs": (
                    'pub const T: &str = include_str!("../dados/t.txt");\n'
                    'pub const B: &[u8] = include_bytes!("../../carimbar-cli/dados/b.bin");\n'
                ),
                "crates/carimbar/dados/t.txt": "versao 1\n",
                "crates/carimbar-cli/dados/b.bin": "binario 1\n",
                "crates/carimbar/raizes/raiz.der": "der 1\n",
                "crates/carimbar/Cargo.toml": "[package]\nname = \"carimbar\"\n",
                "crates/carimbar-cli/Cargo.toml": "[package]\nname = \"carimbar-cli\"\n",
                "crates/carimbar-cli/src/lib.rs": "pub fn cli() {}\n",
                "crates/carimbar-py/Cargo.toml": "[package]\nname = \"carimbar-py\"\n",
                "crates/carimbar-py/src/lib.rs": "pub fn py() {}\n",
                "README.md": "inicio\n",
            }
            head = {
                "crates/carimbar/dados/t.txt": "versao 2\n",
                "crates/carimbar-cli/dados/b.bin": "binario 2\n",
                "crates/carimbar/raizes/raiz.der": "der 2\n",
                "crates/carimbar-cli/Cargo.toml": "[package]\nname = \"carimbar-cli\"\nversion = \"0.1.0\"\n",
                "crates/carimbar-py/Cargo.toml": "[package]\nname = \"carimbar-py\"\nversion = \"0.1.0\"\n",
                "crates/carimbar-py/src/lib.rs": "pub fn py() { 2 }\n",
                "README.md": "fim\n",
            }
            sha = criar_repo(repo, base, head)
            producao = comum.arquivos_producao_alterados(repo, sha)
            self.assertIn("crates/carimbar/dados/t.txt", producao)
            self.assertIn("crates/carimbar-cli/dados/b.bin", producao)
            self.assertIn("crates/carimbar/raizes/raiz.der", producao)
            self.assertIn("crates/carimbar-cli/Cargo.toml", producao)
            self.assertFalse(any("carimbar-py" in p for p in producao))
            self.assertNotIn("README.md", producao)

    def test_bloco_valvulas_nenhuma_e_itens(self):
        vazio = "\n".join(comum.criar_bloco_valvulas([]))
        self.assertIn("VÁLVULAS USADAS", vazio)
        self.assertIn("nenhuma", vazio)
        cheio = "\n".join(comum.criar_bloco_valvulas(["rótulo sem-vermelho: motivo"]))
        self.assertIn("rótulo sem-vermelho: motivo", cheio)

    def test_coletar_valvulas_rotulo_removido_config_e_arquivos(self):
        with tempfile.TemporaryDirectory() as repo:
            base = {
                ".cargo/mutants.toml": "exclude_re = []\n",
                ".github/workflows/outro.yml": "name: Outro\n",
                "crates/x/tests/a.rs": "#[test]\nfn velho() {}\n",
            }
            head = {
                ".cargo/mutants.toml": (
                    "exclude_re = [\n"
                    "  # motivo: equivalente\n"
                    "  \"^crates/x/src/lib.rs:1: replace a with b$\",\n"
                    "]\n"
                ),
                ".github/workflows/outro.yml": "name: Outro\non: {}\n",
                "scripts/trava/novo.py": "x = 1\n",
                "crates/x/tests/a.rs": "x\n",
            }
            sha = criar_repo(repo, base, head)
            itens = comum.coletar_valvulas(
                repo,
                sha,
                ["sem-vermelho"],
                "Sem vermelho: refatoracao\n",
                exempt_a=True,
                removidos=["crates/x/tests/a.rs::velho"],
            )
            texto = "\n".join(itens)
            self.assertIn("sem-vermelho: refatoracao", texto)
            self.assertIn("teste removido", texto)
            self.assertIn("velho", texto)
            self.assertIn("^crates/x/src/lib.rs:1: replace a with b$", texto)
            self.assertIn(".github/workflows/outro.yml", texto)
            self.assertIn("scripts/trava/novo.py", texto)

    def test_valvulas_nao_marca_entrada_inalterada_nem_motivo_vazio(self):
        base = (
            "exclude_re = [\n"
            "  # motivo: alfa\n"
            "  \"^a$\",\n"
            "]\n"
        )
        solto = (
            "exclude_re = [\n"
            "  # motivo: solto\n"
            "  # motivo: alfa\n"
            "  \"^a$\",\n"
            "]\n"
        )
        self.assertEqual(
            comum.ler_entradas_config_mutantes(solto),
            [("alfa", "^a$")],
        )
        sem_motivo = "exclude_re = [\n  \"^a$\",\n]\n"
        self.assertEqual(
            comum.ler_entradas_config_mutantes(sem_motivo),
            [("", "^a$")],
        )
        with tempfile.TemporaryDirectory() as repo:
            head = {
                ".cargo/mutants.toml": solto,
            }
            sha = criar_repo(repo, {".cargo/mutants.toml": base}, head)
            itens = comum.coletar_valvulas(repo, sha, [], "")
            self.assertFalse(any("^a$" in item for item in itens))

            head_sem = {
                ".cargo/mutants.toml": "exclude_re = [\n  \"^b$\",\n]\n",
            }
        with tempfile.TemporaryDirectory() as repo:
            sha2 = criar_repo(repo, {".cargo/mutants.toml": base}, head_sem)
            itens2 = comum.coletar_valvulas(repo, sha2, [], "")
            texto = "\n".join(itens2)
            self.assertIn("^b$", texto)
            self.assertNotIn("(motivo: )", texto)
            self.assertNotIn("(motivo:", texto)

    def test_base_e_primeiro_pai_do_merge_commit(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "teste@example.com")
            git(repo, "config", "user.name", "Teste")
            escrever(repo, "base.txt", "base\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "base")
            ramo_base = git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
            base_sha = git(repo, "rev-parse", "HEAD").strip()
            git(repo, "checkout", "-q", "-b", "feature")
            escrever(repo, "feature.txt", "feature\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "feature")
            feature_sha = git(repo, "rev-parse", "HEAD").strip()
            git(repo, "checkout", "-q", ramo_base)
            escrever(repo, "main.txt", "main\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "main")
            main_sha = git(repo, "rev-parse", "HEAD").strip()
            git(repo, "merge", "-q", "--no-ff", "feature", "-m", "merge")
            self.assertEqual(comum.primeiro_pai_merge(repo), main_sha)
            self.assertNotEqual(comum.primeiro_pai_merge(repo), feature_sha)
            self.assertNotEqual(comum.primeiro_pai_merge(repo), base_sha)
            git(repo, "checkout", "-q", feature_sha)
            with self.assertRaises(RuntimeError):
                comum.primeiro_pai_merge(repo)

    def test_edicao_relevante_so_nas_secoes_lidas(self):
        corpo = "## O quê\nTexto\n\nSem vermelho: refatoracao\n"
        titulo_editado = {
            "action": "edited",
            "changes": {"title": {"from": "Antigo"}},
            "pull_request": {"title": "Novo", "body": corpo},
        }
        self.assertFalse(comum.edicao_relevante(titulo_editado))
        corpo_editado_fora = {
            "action": "edited",
            "changes": {"body": {"from": "## O quê\nOutro texto\n\nSem vermelho: refatoracao\n"}},
            "pull_request": {"body": corpo},
        }
        self.assertFalse(comum.edicao_relevante(corpo_editado_fora))
        corpo_editado_dentro = {
            "action": "edited",
            "changes": {"body": {"from": corpo}},
            "pull_request": {"body": "## O quê\nTexto\n\nSem vermelho: outro motivo\n"},
        }
        self.assertTrue(comum.edicao_relevante(corpo_editado_dentro))
        justificativa_removida = {
            "action": "edited",
            "changes": {"body": {"from": corpo}},
            "pull_request": {"body": "## O quê\nTexto\n"},
        }
        self.assertTrue(comum.edicao_relevante(justificativa_removida))
        justificativa_adicionada = {
            "action": "edited",
            "changes": {"body": {"from": "## O quê\nTexto\n"}},
            "pull_request": {"body": corpo},
        }
        self.assertTrue(comum.edicao_relevante(justificativa_adicionada))
        self.assertTrue(comum.edicao_relevante({"action": "synchronize"}))
        self.assertTrue(comum.edicao_relevante({"action": "labeled"}))
        mudanca_base = {
            "action": "edited",
            "changes": {"base": {"ref": "main", "sha": "abc"}},
            "pull_request": {"body": corpo},
        }
        self.assertTrue(comum.edicao_relevante(mudanca_base))
        mudanca_base_e_corpo_irrelevante = {
            "action": "edited",
            "changes": {
                "base": {"ref": "main", "sha": "def"},
                "body": {"from": "## O quê\nOutro texto\n\nSem vermelho: refatoracao\n"},
            },
            "pull_request": {"body": corpo},
        }
        self.assertTrue(comum.edicao_relevante(mudanca_base_e_corpo_irrelevante))

    def test_rodar_git_decodifica_saida_invalida_com_replace(self):
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "teste@example.com")
            git(repo, "config", "user.name", "Teste")
            caminho = os.path.join(repo, "binario.bin")
            with open(caminho, "wb") as arquivo:
                arquivo.write(b"antes \xff\xfe depois\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "binario")
            resultado = comum.rodar_git(repo, ["show", "HEAD:binario.bin"])
            self.assertEqual(resultado.returncode, 0)
            self.assertIn("antes", resultado.stdout)
            self.assertIn("depois", resultado.stdout)
            self.assertIn("\ufffd", resultado.stdout)


if __name__ == "__main__":
    unittest.main()
