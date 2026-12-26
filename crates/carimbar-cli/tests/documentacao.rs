//! Testes de documentação contra as tabelas do INSTALL.md.

use std::collections::{BTreeMap, BTreeSet};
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

/// Trecho entre os marcadores `<!-- nome:inicio -->` e `<!-- nome:fim -->`.
fn trecho_entre(texto: &str, arquivo: &str, nome: &str) -> Result<String, String> {
    let inicio = format!("<!-- {nome}:inicio -->");
    let fim = format!("<!-- {nome}:fim -->");
    let posicao = texto
        .find(&inicio)
        .ok_or_else(|| format!("{arquivo}: marcador {inicio} ausente"))?;
    let depois = &texto[posicao + inicio.len()..];
    let fim_relativo = depois
        .find(&fim)
        .ok_or_else(|| format!("{arquivo}: marcador {fim} ausente"))?;
    Ok(depois[..fim_relativo].to_owned())
}

fn comparar_conjunto(
    nome: &str,
    tipo: &str,
    arquivo: &str,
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
            "tabela {nome}: {tipo} '{item}' está no código mas falta em {arquivo}"
        ));
    }
    for item in da_documentacao.difference(&do_codigo) {
        erros.push(format!(
            "tabela {nome}: {tipo} '{item}' está em {arquivo} mas não existe no código"
        ));
    }
    if erros.is_empty() {
        Ok(())
    } else {
        Err(erros.join("; "))
    }
}

fn codigos_de_saida_do_codigo(fonte: &str) -> Vec<String> {
    fonte
        .lines()
        .filter_map(|linha| {
            let linha = linha.trim();
            if !linha.starts_with("const CODIGO_") {
                return None;
            }
            let inicio = linha.find(": u8 = ")? + ": u8 = ".len();
            let resto = &linha[inicio..];
            let fim = resto.find(';')?;
            let valor = resto[..fim].trim();
            (!valor.is_empty()).then_some(valor.to_owned())
        })
        .collect()
}

/// Códigos entre crases de uma célula de tabela.
fn codigos_da_celula(celula: &str) -> Vec<String> {
    let mut valores = Vec::new();
    let mut resto = celula;
    while let Some(inicio) = resto.find('`') {
        let depois = &resto[inicio + 1..];
        let Some(fim) = depois.find('`') else {
            break;
        };
        let valor = depois[..fim].trim();
        if !valor.is_empty() {
            valores.push(valor.to_owned());
        }
        resto = &depois[fim + 1..];
    }
    valores
}

/// Códigos das duas primeiras colunas de uma tabela, sem cabeçalho nem separador.
fn codigos_das_duas_primeiras_colunas(bloco: &str) -> (Vec<String>, Vec<String>) {
    let mut primeira = Vec::new();
    let mut segunda = Vec::new();
    for linha in bloco.lines() {
        let linha = linha.trim();
        if !linha.starts_with('|') {
            continue;
        }
        let celulas = linha
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect::<Vec<_>>();
        if celulas.len() < 2 || celulas[0].contains("---") {
            continue;
        }
        if celulas[0].trim_matches('`') == "estado" {
            continue;
        }
        primeira.extend(codigos_da_celula(celulas[0]));
        segunda.extend(codigos_da_celula(celulas[1]));
    }
    (primeira, segunda)
}

/// Valores estáveis de `EstadoOperacao::as_str`.
fn estados_do_codigo(fonte: &str) -> Vec<String> {
    let inicio = fonte
        .find("impl EstadoOperacao {")
        .expect("impl EstadoOperacao");
    let fim = fonte[inicio..]
        .find("fn from_str")
        .expect("fn from_str de EstadoOperacao");
    codigos_de_erro_do_codigo(&fonte[inicio..inicio + fim])
}

/// Valores estáveis de `AcaoOperacao::as_str`.
fn acoes_do_codigo(fonte: &str) -> Vec<String> {
    codigos_de_erro_do_codigo(fonte)
}

fn verificar_codigos_de_saida(readme: &str, fonte_cli: &str) -> Result<(), String> {
    let bloco = trecho_entre(readme, "README.md", "codigos-saida")?;
    let documentacao = bloco
        .lines()
        .filter_map(primeira_celula_com_codigo)
        .collect::<Vec<_>>();
    if documentacao.is_empty() {
        return Err("README.md: tabela codigos-saida sem códigos".to_owned());
    }
    let mut codigo = codigos_de_saida_do_codigo(fonte_cli);
    codigo.push("0".to_owned());
    comparar_conjunto(
        "codigos-saida",
        "código",
        "README.md",
        &documentacao,
        &codigo,
    )
}

fn verificar_estado_e_acao(
    rejeicoes: &str,
    fonte_estado: &str,
    fonte_acao: &str,
) -> Result<(), String> {
    let bloco = trecho_entre(rejeicoes, "docs/rejeicoes.md", "estado-acao")?;
    let (estados, acoes) = codigos_das_duas_primeiras_colunas(&bloco);
    if estados.is_empty() || acoes.is_empty() {
        return Err("docs/rejeicoes.md: tabela estado-acao vazia".to_owned());
    }
    comparar_conjunto(
        "estado-acao",
        "estado",
        "docs/rejeicoes.md",
        &estados,
        &estados_do_codigo(fonte_estado),
    )?;
    comparar_conjunto(
        "estado-acao",
        "ação",
        "docs/rejeicoes.md",
        &acoes,
        &acoes_do_codigo(fonte_acao),
    )
}

/// Comandos `carimbar ...` dos blocos de código, com as opções usadas.
fn comandos_dos_blocos(texto: &str) -> Vec<(String, Vec<String>)> {
    let mut comandos = Vec::new();
    let mut dentro = false;
    let mut atual = String::new();
    for linha in texto.lines() {
        let limpa = linha.trim();
        if limpa.starts_with("```") {
            dentro = !dentro;
            atual.clear();
            continue;
        }
        if !dentro {
            continue;
        }
        if atual.is_empty() {
            if limpa.starts_with("carimbar ") {
                atual.push_str(limpa);
            } else {
                continue;
            }
        } else {
            atual.push(' ');
            atual.push_str(limpa);
        }
        if atual.trim_end().ends_with('\\') {
            atual = atual.trim_end().trim_end_matches('\\').to_owned();
            continue;
        }
        if let Some(comando) = comando_da_linha(&atual) {
            comandos.push(comando);
        }
        atual.clear();
    }
    comandos
}

/// Opções globais que não consomem valor.
const OPCOES_SEM_VALOR: [&str; 2] = ["--json", "--version"];

fn comando_da_linha(linha: &str) -> Option<(String, Vec<String>)> {
    let mut tokens = linha.split_whitespace();
    if tokens.next()? != "carimbar" {
        return None;
    }
    let mut nome = None;
    let mut opcoes = Vec::new();
    let mut pular_valor = false;
    for token in tokens {
        if pular_valor {
            pular_valor = false;
            continue;
        }
        if token.starts_with("--") {
            let opcao = token.split('=').next().unwrap_or(token).to_owned();
            pular_valor = token.contains('=') || !OPCOES_SEM_VALOR.contains(&opcao.as_str());
            opcoes.push(opcao);
            continue;
        }
        if token.starts_with('-') {
            continue;
        }
        if nome.is_none() {
            nome = Some(token.to_owned());
        }
    }
    nome.map(|nome| (nome, opcoes))
}

fn ajuda(argumentos: &[&str]) -> String {
    let saida = std::process::Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .args(argumentos)
        .output()
        .expect("executa o binário carimbar");
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    )
}

fn ferramentas_mcp(fonte: &str) -> Vec<String> {
    let mut nomes = Vec::new();
    let mut pendente = false;
    for linha in fonte.lines() {
        let limpa = linha.trim();
        if limpa.starts_with("#[tool(") {
            pendente = true;
            continue;
        }
        if pendente && let Some(resto) = limpa.strip_prefix("fn ") {
            if let Some((nome, _)) = resto.split_once('(') {
                nomes.push(nome.trim().to_owned());
            }
            pendente = false;
        }
    }
    nomes
}

fn nomes_python(fonte: &str) -> Vec<String> {
    let mut nomes = Vec::new();
    let mut pymethods = false;
    let mut pyfunction = false;
    for linha in fonte.lines() {
        let limpa = linha.trim();
        if limpa == "#[pymethods]" {
            pymethods = true;
            continue;
        }
        if limpa == "#[pyfunction]" {
            pyfunction = true;
            continue;
        }
        if pymethods && linha.starts_with('}') {
            pymethods = false;
            continue;
        }
        let Some(resto) = limpa.strip_prefix("fn ") else {
            continue;
        };
        if (pymethods || pyfunction)
            && let Some((nome, _)) = resto.split_once('(')
        {
            nomes.push(nome.trim().to_owned());
        }
        pyfunction = false;
    }
    nomes
}

/// Nomes chamados nos blocos Python das interfaces documentadas.
fn metodos_citados(texto: &str) -> Vec<String> {
    let mut nomes = Vec::new();
    for receptor in ["emissor.", "cofre.", "carimbar."] {
        let mut resto = texto;
        while let Some(posicao) = resto.find(receptor) {
            let depois = &resto[posicao + receptor.len()..];
            let nome = depois
                .chars()
                .take_while(|caractere| caractere.is_alphanumeric() || *caractere == '_')
                .collect::<String>();
            let seguinte = depois[nome.len()..].trim_start();
            if !nome.is_empty() && seguinte.starts_with('(') {
                nomes.push(nome);
            }
            resto = depois;
        }
    }
    nomes
}

/// Blocos de código da seção, com a linguagem informada na cerca.
fn blocos_de_codigo(texto: &str) -> Vec<(String, String)> {
    let mut blocos = Vec::new();
    let mut dentro = false;
    let mut linguagem = String::new();
    let mut corpo = String::new();
    for linha in texto.lines() {
        let limpa = linha.trim();
        if let Some(cerca) = limpa.strip_prefix("```") {
            if dentro {
                blocos.push((linguagem.clone(), corpo.clone()));
                corpo.clear();
                dentro = false;
            } else {
                linguagem = cerca.trim().to_owned();
                dentro = true;
            }
            continue;
        }
        if dentro {
            corpo.push_str(linha);
            corpo.push('\n');
        }
    }
    blocos
}

/// Chamadas MCP dos exemplos: ferramenta e nomes dos argumentos.
fn chamadas_mcp(texto: &str) -> Vec<(String, Vec<String>)> {
    let mut chamadas = Vec::new();
    for (linguagem, corpo) in blocos_de_codigo(texto) {
        if linguagem != "json" {
            continue;
        }
        let Ok(valor) = serde_json::from_str::<serde_json::Value>(&corpo) else {
            continue;
        };
        let Some(nome) = valor.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let mut argumentos = Vec::new();
        if let Some(objeto) = valor
            .get("arguments")
            .and_then(serde_json::Value::as_object)
        {
            argumentos.extend(objeto.keys().cloned());
        }
        chamadas.push((nome.to_owned(), argumentos));
    }
    chamadas
}

/// Campos da struct de requisição de cada ferramenta MCP.
fn campos_das_ferramentas(fonte: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut assinaturas = Vec::new();
    let mut pendente = false;
    let mut atual: Option<(String, Option<String>)> = None;
    for linha in fonte.lines() {
        let limpa = linha.trim();
        if limpa.starts_with("#[tool(") {
            pendente = true;
            continue;
        }
        if pendente && let Some(resto) = limpa.strip_prefix("fn ") {
            if let Some((nome, _)) = resto.split_once('(') {
                atual = Some((nome.trim().to_owned(), None));
            }
            pendente = false;
            continue;
        }
        let Some((_, requisicao)) = atual.as_mut() else {
            continue;
        };
        if let Some(inicio) = limpa.find("Parameters<") {
            let resto = &limpa[inicio + "Parameters<".len()..];
            if let Some(fim) = resto.find('>') {
                *requisicao = Some(resto[..fim].trim().to_owned());
            }
        }
        if limpa.starts_with(')')
            && let Some(par) = atual.take()
        {
            assinaturas.push(par);
        }
    }
    if let Some(par) = atual.take() {
        assinaturas.push(par);
    }

    let mut campos = BTreeMap::new();
    let mut estrutura: Option<String> = None;
    for linha in fonte.lines() {
        let limpa = linha.trim();
        if let Some(resto) = limpa.strip_prefix("struct ")
            && let Some((nome, _)) = resto.split_once(' ')
        {
            estrutura = Some(nome.trim().to_owned());
            continue;
        }
        let Some(nome) = estrutura.as_ref() else {
            continue;
        };
        if linha.starts_with('}') {
            estrutura = None;
            continue;
        }
        if limpa.starts_with("#[") || limpa.is_empty() {
            continue;
        }
        if let Some((campo, _)) = limpa.split_once(':') {
            campos
                .entry(nome.clone())
                .or_insert_with(BTreeSet::new)
                .insert(campo.trim().to_owned());
        }
    }

    let mut resultado = BTreeMap::new();
    for (ferramenta, requisicao) in assinaturas {
        let campos_da_requisicao = requisicao
            .as_ref()
            .and_then(|nome| campos.get(nome).cloned())
            .unwrap_or_default();
        resultado.insert(ferramenta, campos_da_requisicao);
    }
    resultado
}

fn verificar_chamadas_mcp(secao: &str, fonte_mcp: &str) -> Result<(), String> {
    let ferramentas = ferramentas_mcp(fonte_mcp);
    if ferramentas.is_empty() {
        return Err("nenhuma ferramenta MCP encontrada no código".to_owned());
    }
    let chamadas = chamadas_mcp(secao);
    if chamadas.is_empty() {
        return Err("a seção da recuperação precisa de exemplos de MCP".to_owned());
    }
    let campos = campos_das_ferramentas(fonte_mcp);
    for (nome, argumentos) in chamadas {
        if !ferramentas.iter().any(|ferramenta| ferramenta == &nome) {
            return Err(format!(
                "ferramenta MCP citada não existe no código: {nome}"
            ));
        }
        let aceitos = campos.get(&nome).cloned().unwrap_or_default();
        if aceitos.is_empty() {
            return Err(format!(
                "a ferramenta {nome} precisa de campos de requisição no código"
            ));
        }
        for argumento in argumentos {
            if !aceitos.contains(&argumento) {
                return Err(format!(
                    "argumento {argumento} não existe na requisição de {nome}"
                ));
            }
        }
    }
    Ok(())
}

const CNPJ_SINTETICO: &str = "00000001000136";

fn verificar_exemplos_sem_segredo(secao: &str) -> Result<(), String> {
    for proibido in [
        "CARIMBAR_SENHA_PFX",
        "CARIMBAR_KEK",
        ".p12",
        ".pfx",
        "-----BEGIN",
        "PRIVATE KEY",
    ] {
        if secao.contains(proibido) {
            return Err(format!(
                "a seção da recuperação cita conteúdo proibido: {proibido}"
            ));
        }
    }
    let mut numeros = Vec::new();
    let mut atual = String::new();
    for caractere in secao.chars() {
        if caractere.is_ascii_digit() {
            atual.push(caractere);
            continue;
        }
        if atual.len() == 14 {
            numeros.push(atual.clone());
        }
        atual.clear();
    }
    if atual.len() == 14 {
        numeros.push(atual);
    }
    for numero in numeros {
        if numero != CNPJ_SINTETICO {
            return Err(format!(
                "a seção da recuperação usa um CNPJ que não é o sintético: {numero}"
            ));
        }
    }
    Ok(())
}

#[test]
fn readme_lista_os_codigos_de_saida_do_codigo() {
    let raiz = raiz();
    let readme = ler(&raiz.join("README.md")).expect("lê README.md");
    let fonte = ler(&raiz.join("crates/carimbar-cli/src/cli.rs")).expect("lê cli.rs");
    verificar_codigos_de_saida(&readme, &fonte)
        .expect("README.md precisa listar os códigos de saída do código, mais o 0");
}

#[test]
fn readme_e_install_apontam_para_a_secao_de_recuperacao() {
    let raiz = raiz();
    let readme = ler(&raiz.join("README.md")).expect("lê README.md");
    let install = ler(&raiz.join("INSTALL.md")).expect("lê INSTALL.md");
    let alvo = "docs/rejeicoes.md#consultar-confirmar-e-reenviar";
    assert!(readme.contains(alvo), "README.md precisa apontar {alvo}");
    assert!(install.contains(alvo), "INSTALL.md precisa apontar {alvo}");
}

#[test]
fn rejeicoes_estados_e_acoes_batem_com_o_codigo() {
    let raiz = raiz();
    let rejeicoes = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let fonte_estado = ler(&raiz.join("crates/carimbar/src/journal.rs")).expect("lê journal.rs");
    let fonte_acao =
        ler(&raiz.join("crates/carimbar/src/contexto_operacao.rs")).expect("lê contexto");
    verificar_estado_e_acao(&rejeicoes, &fonte_estado, &fonte_acao)
        .expect("docs/rejeicoes.md precisa listar os estados e as ações do código");
}

#[test]
fn comandos_dos_exemplos_existem_na_ajuda_do_binario() {
    let raiz = raiz();
    let texto = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let secao = trecho_entre(&texto, "docs/rejeicoes.md", "recuperacao")
        .expect("docs/rejeicoes.md precisa delimitar a seção da recuperação");
    let comandos = comandos_dos_blocos(&secao);
    assert!(
        !comandos.is_empty(),
        "a seção da recuperação precisa de exemplos de CLI"
    );
    let geral = ajuda(&["--help"]);
    for (comando, opcoes) in comandos {
        assert!(
            geral.contains(&comando),
            "comando citado nos exemplos não está na ajuda: {comando}"
        );
        let especifica = ajuda(&[&comando, "--help"]);
        assert!(
            especifica.contains("Usage"),
            "subcomando sem ajuda própria: {comando}"
        );
        for opcao in opcoes {
            assert!(
                especifica.contains(&opcao) || geral.contains(&opcao),
                "opção {opcao} não existe em {comando}"
            );
        }
    }
}

#[test]
fn ferramentas_e_metodos_dos_exemplos_existem_no_codigo() {
    let raiz = raiz();
    let texto = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let secao = trecho_entre(&texto, "docs/rejeicoes.md", "recuperacao")
        .expect("docs/rejeicoes.md precisa delimitar a seção da recuperação");
    let fonte_mcp = ler(&raiz.join("crates/carimbar-cli/src/mcp/mod.rs")).expect("lê o MCP");
    verificar_chamadas_mcp(&secao, &fonte_mcp)
        .expect("as chamadas de MCP precisam existir com os argumentos da requisição");
    let fonte_python = ler(&raiz.join("crates/carimbar-py/src/lib.rs")).expect("lê o binding");
    let metodos = nomes_python(&fonte_python);
    assert!(
        !metodos.is_empty(),
        "nenhum método Python encontrado no binding"
    );
    let citados = metodos_citados(&secao);
    assert!(
        !citados.is_empty(),
        "a seção da recuperação precisa de exemplos de Python"
    );
    for nome in citados {
        assert!(
            metodos.iter().any(|metodo| metodo == &nome),
            "método Python citado não existe no binding: {nome}"
        );
    }
}

#[test]
fn argumento_de_mcp_fora_da_requisicao_falha_com_o_nome() {
    let raiz = raiz();
    let texto = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let secao = trecho_entre(&texto, "docs/rejeicoes.md", "recuperacao")
        .expect("docs/rejeicoes.md precisa delimitar a seção da recuperação");
    let fonte_mcp = ler(&raiz.join("crates/carimbar-cli/src/mcp/mod.rs")).expect("lê o MCP");
    let inventado = secao.replacen(
        "\"arguments\": {\"token\": \"token-de-exemplo\"}",
        "\"arguments\": {\"token\": \"token-de-exemplo\", \"empresa\": \"00000001000136\"}",
        1,
    );
    let erro = verificar_chamadas_mcp(&inventado, &fonte_mcp)
        .expect_err("argumento inexistente precisa falhar");
    assert!(erro.contains("empresa"), "{erro}");
    assert!(erro.contains("confirmar_emissao"), "{erro}");
}

#[test]
fn exemplos_da_recuperacao_nao_trazem_segredo_nem_outro_cnpj() {
    let raiz = raiz();
    let texto = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let secao = trecho_entre(&texto, "docs/rejeicoes.md", "recuperacao")
        .expect("docs/rejeicoes.md precisa delimitar a seção da recuperação");
    verificar_exemplos_sem_segredo(&secao).expect("exemplos sem segredo e sem CNPJ real");
}

#[test]
fn copias_divergentes_revelam_erro_na_tabela_de_codigos_de_saida() {
    let raiz = raiz();
    let readme = ler(&raiz.join("README.md")).expect("lê README.md");
    let fonte = ler(&raiz.join("crates/carimbar-cli/src/cli.rs")).expect("lê cli.rs");
    let sem_zero = readme.replacen("| `0` | Sucesso |\n", "", 1);
    let erro = verificar_codigos_de_saida(&sem_zero, &fonte)
        .expect_err("a tabela sem o código 0 precisa falhar");
    assert!(erro.contains("codigos-saida"), "{erro}");
    assert!(erro.contains("'0'"), "{erro}");
    assert!(erro.contains("falta em README.md"), "{erro}");
    let inventado = readme.replacen(
        "<!-- codigos-saida:fim -->",
        "| `9` | Inventado |\n<!-- codigos-saida:fim -->",
        1,
    );
    let erro = verificar_codigos_de_saida(&inventado, &fonte)
        .expect_err("a tabela com código inventado precisa falhar");
    assert!(erro.contains("'9'"), "{erro}");
    assert!(erro.contains("não existe no código"), "{erro}");
}

#[test]
fn copias_divergentes_revelam_erro_na_tabela_de_estado_e_acao() {
    let raiz = raiz();
    let rejeicoes = ler(&raiz.join("docs/rejeicoes.md")).expect("lê docs/rejeicoes.md");
    let fonte_estado = ler(&raiz.join("crates/carimbar/src/journal.rs")).expect("lê journal.rs");
    let fonte_acao =
        ler(&raiz.join("crates/carimbar/src/contexto_operacao.rs")).expect("lê contexto");
    let sem_estado = rejeicoes.replacen(
        "| `denegada` | `nenhuma` |",
        "| `denegada_ausente` | `nenhuma` |",
        1,
    );
    let erro = verificar_estado_e_acao(&sem_estado, &fonte_estado, &fonte_acao)
        .expect_err("a tabela sem um estado precisa falhar");
    assert!(erro.contains("estado"), "{erro}");
    assert!(erro.contains("'denegada'"), "{erro}");
    let sem_acao = rejeicoes.replacen("| `cancelada` | `nenhuma` |", "| `cancelada` | `nada` |", 1);
    let erro = verificar_estado_e_acao(&sem_acao, &fonte_estado, &fonte_acao)
        .expect_err("a tabela com ação inventada precisa falhar");
    assert!(erro.contains("ação"), "{erro}");
    assert!(erro.contains("'nada'"), "{erro}");
    assert!(erro.contains("não existe no código"), "{erro}");
}
