//! Testes de documentação contra as tabelas do INSTALL.md.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use carimbar::diagnostico::DADOS_NECESSARIOS_VALIDOS;

fn raiz() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn ler(caminho: &Path) -> Result<String, String> {
    fs::read_to_string(caminho)
        .map_err(|erro| format!("não foi possível ler {}: {erro}", caminho.display()))
}

fn bloco_delimitado(texto: &str, nome: &str) -> Result<String, String> {
    let inicio = format!("<!-- {nome}:inicio -->");
    let fim = format!("<!-- {nome}:fim -->");
    let posicao = texto
        .find(&inicio)
        .ok_or_else(|| format!("INSTALL.md: marcador {inicio} ausente"))?;
    let depois = &texto[posicao + inicio.len()..];
    let fim_relativo = depois
        .find(&fim)
        .ok_or_else(|| format!("INSTALL.md: marcador {fim} ausente"))?;
    Ok(depois[..fim_relativo].to_owned())
}

fn primeira_celula_com_codigo(linha: &str) -> Option<String> {
    let linha = linha.trim();
    if !linha.starts_with('|') {
        return None;
    }
    let celula = linha.trim_matches('|').split('|').next()?.trim();
    let inicio = celula.find('`')?;
    let resto = &celula[inicio + 1..];
    let fim = resto.find('`')?;
    let valor = resto[..fim].trim();
    if valor.is_empty() {
        None
    } else {
        Some(valor.to_owned())
    }
}

fn identificadores_da_tabela(texto: &str, nome: &str) -> Result<Vec<String>, String> {
    let bloco = bloco_delimitado(texto, nome)?;
    let identificadores = bloco
        .lines()
        .filter_map(primeira_celula_com_codigo)
        .collect::<Vec<_>>();
    if identificadores.is_empty() {
        return Err(format!("INSTALL.md: tabela {nome} sem identificadores"));
    }
    Ok(identificadores)
}

fn comparar_tabela(
    nome: &str,
    tipo: &str,
    documentacao: &[String],
    codigo: &[String],
) -> Result<(), String> {
    let da_documentacao = documentacao
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let do_codigo = codigo.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut erros = Vec::new();
    for item in do_codigo.difference(&da_documentacao) {
        erros.push(format!(
            "tabela {nome}: {tipo} '{item}' está no código mas falta em INSTALL.md"
        ));
    }
    for item in da_documentacao.difference(&do_codigo) {
        erros.push(format!(
            "tabela {nome}: {tipo} '{item}' está em INSTALL.md mas não existe no código"
        ));
    }
    if erros.is_empty() {
        Ok(())
    } else {
        Err(erros.join("; "))
    }
}

fn codigos_de_erro_do_codigo(fonte: &str) -> Vec<String> {
    fonte
        .lines()
        .filter_map(|linha| {
            let linha = linha.trim();
            if !linha.starts_with("Self::") || !linha.contains("=> \"") {
                return None;
            }
            let inicio = linha.find("=> \"")? + "=> \"".len();
            let resto = &linha[inicio..];
            let fim = resto.find('"')?;
            Some(resto[..fim].to_owned())
        })
        .collect()
}

fn chaves_do_diagnostico(fonte: &str) -> Vec<String> {
    fonte
        .lines()
        .filter_map(|linha| {
            let linha = linha.trim();
            if !linha.starts_with("pub const CHAVE_") {
                return None;
            }
            let inicio = linha.find("= \"")? + "= \"".len();
            let resto = &linha[inicio..];
            let fim = resto.find('"')?;
            Some(resto[..fim].to_owned())
        })
        .collect()
}

fn verificar_arquivo(caminho: &Path) -> Result<(), String> {
    let texto = ler(caminho)?;
    let raiz = raiz();
    let dados_documentacao = identificadores_da_tabela(&texto, "dados-configuracao")?;
    let dados_codigo = DADOS_NECESSARIOS_VALIDOS
        .iter()
        .map(|item| (*item).to_owned())
        .collect::<Vec<_>>();
    comparar_tabela(
        "dados-configuracao",
        "chave",
        &dados_documentacao,
        &dados_codigo,
    )?;

    let fonte_codigos = ler(&raiz.join("crates/carimbar/src/codigo_erro.rs"))?;
    let codigos_documentacao = identificadores_da_tabela(&texto, "codigos-erro")?;
    comparar_tabela(
        "codigos-erro",
        "código",
        &codigos_documentacao,
        &codigos_de_erro_do_codigo(&fonte_codigos),
    )?;

    let fonte_diagnostico = ler(&raiz.join("crates/carimbar/src/diagnostico.rs"))?;
    let chaves_documentacao = identificadores_da_tabela(&texto, "chaves-diagnostico")?;
    comparar_tabela(
        "chaves-diagnostico",
        "chave",
        &chaves_documentacao,
        &chaves_do_diagnostico(&fonte_diagnostico),
    )
}

#[test]
fn documentacao_bate_com_codigo() {
    let caminho = raiz().join("INSTALL.md");
    verificar_arquivo(&caminho).expect("INSTALL.md precisa bater com as tabelas do código");
}

fn remover_identificador(texto: &str, tabela: &str, identificador: &str) -> String {
    let inicio = format!("<!-- {tabela}:inicio -->");
    let fim = format!("<!-- {tabela}:fim -->");
    let mut dentro = false;
    let mut linhas = Vec::new();
    for linha in texto.lines() {
        if linha.contains(&inicio) {
            dentro = true;
        }
        if linha.contains(&fim) {
            dentro = false;
        }
        if dentro && primeira_celula_com_codigo(linha).as_deref() == Some(identificador) {
            continue;
        }
        linhas.push(linha);
    }
    let mut resultado = linhas.join("\n");
    if texto.ends_with('\n') {
        resultado.push('\n');
    }
    resultado
}

fn adicionar_identificador(texto: &str, tabela: &str, identificador: &str) -> String {
    let fim = format!("<!-- {tabela}:fim -->");
    let linha = format!("| `{identificador}` | inventado |\n");
    texto.replacen(&fim, &format!("{linha}{fim}"), 1)
}

fn copia_temporaria(nome: &str, texto: &str) -> PathBuf {
    let diretorio = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("documentacao-{nome}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&diretorio);
    fs::create_dir_all(&diretorio).expect("diretório temporário");
    let caminho = diretorio.join("INSTALL.md");
    fs::write(&caminho, texto).expect("cópia temporária do INSTALL.md");
    caminho
}

#[test]
fn copias_temporarias_revelam_divergencias_de_chave_e_codigo() {
    let original = ler(&raiz().join("INSTALL.md")).expect("lê INSTALL.md");
    let casos = [
        (
            "chave-removida",
            remover_identificador(&original, "dados-configuracao", "email"),
            "dados-configuracao",
            "email",
            "falta em INSTALL.md",
        ),
        (
            "codigo-removido",
            remover_identificador(&original, "codigos-erro", "transporte"),
            "codigos-erro",
            "transporte",
            "falta em INSTALL.md",
        ),
        (
            "chave-inventada",
            adicionar_identificador(&original, "dados-configuracao", "chave_inventada"),
            "dados-configuracao",
            "chave_inventada",
            "não existe no código",
        ),
        (
            "codigo-inventado",
            adicionar_identificador(&original, "codigos-erro", "codigo_inventado"),
            "codigos-erro",
            "codigo_inventado",
            "não existe no código",
        ),
    ];
    for (nome, texto, tabela, identificador, sentido) in casos {
        let caminho = copia_temporaria(nome, &texto);
        let erro = verificar_arquivo(&caminho)
            .expect_err("a cópia divergente do INSTALL.md precisa falhar");
        assert!(erro.contains(tabela), "{nome}: {erro}");
        assert!(
            erro.contains(&format!("'{identificador}'")),
            "{nome}: {erro}"
        );
        assert!(erro.contains(sentido), "{nome}: {erro}");
    }
}

#[test]
fn arquivos_da_documentacao_existem_com_links_e_frases_exigidos() {
    let raiz = raiz();
    for arquivo in ["INSTALL.md", "AGENTS.md"] {
        assert!(
            raiz.join(arquivo).is_file(),
            "{arquivo} precisa existir na raiz"
        );
    }
    let readme = ler(&raiz.join("README.md")).expect("lê README.md");
    assert!(
        readme.contains("INSTALL.md"),
        "README.md precisa apontar INSTALL.md"
    );
    let install = ler(&raiz.join("INSTALL.md")).expect("lê INSTALL.md");
    let frases = [
        "Nunca peça a senha do certificado no chat nem a passe como argumento de linha de comando.",
        "Nunca ligue `CARIMBAR_PRODUCAO=1` nem promova para produção sem o OK explícito do usuário.",
        "Nunca versione o certificado.",
        "Nunca apague o cofre nem o journal.",
    ];
    for frase in frases {
        assert!(
            install.contains(frase),
            "frase ausente em INSTALL.md: {frase}"
        );
    }
    let agents = ler(&raiz.join("AGENTS.md")).expect("lê AGENTS.md");
    let mut restante = agents.as_str();
    let mut encontrados = 0;
    while let Some(inicio) = restante.find("](") {
        let depois = &restante[inicio + 2..];
        let Some(fim) = depois.find(')') else {
            break;
        };
        let link = depois[..fim].trim();
        restante = &depois[fim + 1..];
        if link.starts_with("http://") || link.starts_with("https://") || link.starts_with('#') {
            continue;
        }
        let alvo = link.split('#').next().unwrap_or(link);
        assert!(
            raiz.join(alvo).is_file(),
            "link do AGENTS.md aponta para arquivo ausente: {link}"
        );
        encontrados += 1;
    }
    assert!(encontrados >= 2, "AGENTS.md precisa ter links locais");
    assert!(
        agents.contains("](INSTALL.md)"),
        "AGENTS.md precisa apontar INSTALL.md"
    );
    assert!(
        agents.contains("](CONTRIBUTING.md)"),
        "AGENTS.md precisa apontar CONTRIBUTING.md"
    );
}
