//! Decifra de PKCS#12 legado com RC2-40.
//!
//! O padrão `openssl pkcs12 -legacy` cifra os certificados com
//! `pbeWithSHAAnd40BitRC2-CBC` e o saco de chave com `pbeWithSHAAnd3KeyTripleDES-CBC`.
//! O `p12-keystore` lê o 3DES, mas exige chave RC2 de 16 bytes e rejeita a chave de
//! 5 bytes do RC2-40 com `InvalidLength`, o que derruba a importação do arquivo
//! inteiro. Este módulo decifra somente os cofres RC2-40 (RC2 conforme a RFC 2268
//! sobre o KDF do PKCS#12 da RFC 7292) e os entrega em claro, como cofres `data`,
//! formato que [`crate::cert::CertificadoA1`] importa com
//! `Pkcs12ImportPolicy::Strict`.
//!
//! O MAC SHA-1 do PKCS#12 é conferido antes da decifra; com outro MAC o PFX
//! reescrito fica sem MAC e a senha é conferida pela decifra do saco de chave.
//! Cifras que este crate não lê (RC2-128, RC4 e 3DES de duas chaves) não são
//! aceitas: a importação termina em [`ErroCertificado::AlgoritmoNaoSuportado`].

use crate::cert::erro::ErroCertificado;

const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_PKCS7_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_PBE_SHA1_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];
const OIDS_PBE_NAO_SUPORTADOS: [&[u8]; 4] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x01],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x02],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x04],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05],
];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];

const TAG_INTEIRO: u8 = 0x02;
const TAG_OCTETOS: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCIA: u8 = 0x30;
const TAG_CONTEXTO_PRIMITIVO: u8 = 0x80;
const TAG_CONTEXTO_CONSTRUIDO: u8 = 0xa0;

const CHAVE_RC2_40: usize = 5;
const BLOCO: usize = 8;
const BLOCO_SHA1: usize = 64;
const TAMANHO_SHA1: usize = 20;
const V_PKCS12: usize = 64;
const ID_CHAVE: u8 = 1;
const ID_IV: u8 = 2;
const ID_MAC: u8 = 3;
const MAX_ITERACOES: usize = 1_000_000;
const MAX_COMPRIMENTO: usize = 4;

const TABELA_PI: [u8; 256] = [
    217, 120, 249, 196, 25, 221, 181, 237, 40, 233, 253, 121, 74, 160, 216, 157, 198, 126, 55, 131,
    43, 118, 83, 142, 98, 76, 100, 136, 68, 139, 251, 162, 23, 154, 89, 245, 135, 179, 79, 19, 97,
    69, 109, 141, 9, 129, 125, 50, 189, 143, 64, 235, 134, 183, 123, 11, 240, 149, 33, 34, 92, 107,
    78, 130, 84, 214, 101, 147, 206, 96, 178, 28, 115, 86, 192, 20, 167, 140, 241, 220, 18, 117,
    202, 31, 59, 190, 228, 209, 66, 61, 212, 48, 163, 60, 182, 38, 111, 191, 14, 218, 70, 105, 7,
    87, 39, 242, 29, 155, 188, 148, 67, 3, 248, 17, 199, 246, 144, 239, 62, 231, 6, 195, 213, 47,
    200, 102, 30, 215, 8, 232, 234, 222, 128, 82, 238, 247, 132, 170, 114, 172, 53, 77, 106, 42,
    150, 26, 210, 113, 90, 21, 73, 116, 75, 159, 208, 94, 4, 24, 164, 236, 194, 224, 65, 110, 15,
    81, 203, 204, 36, 145, 175, 80, 161, 244, 112, 57, 153, 124, 58, 133, 35, 184, 180, 122, 252,
    2, 54, 91, 37, 85, 151, 49, 45, 93, 250, 152, 227, 138, 146, 174, 5, 223, 41, 16, 103, 108,
    186, 201, 211, 0, 230, 207, 225, 158, 168, 44, 99, 22, 1, 63, 88, 226, 137, 169, 13, 56, 52,
    27, 171, 51, 255, 176, 187, 72, 12, 95, 185, 177, 205, 46, 197, 243, 219, 71, 229, 165, 156,
    119, 10, 166, 32, 104, 254, 127, 193, 173,
];

/// Decisão da leitura de um PFX legado.
enum Desembrulho {
    /// O PFX não usa RC2-40; nada a reescrever.
    Intacto,
    /// O PFX foi reescrito com os cofres RC2-40 em claro.
    Normalizado(Vec<u8>),
    /// O MAC do PFX não confere com a senha informada.
    SenhaIncorreta,
    /// O PFX usa RC2-128, RC4 ou 3DES de duas chaves.
    NaoSuportado,
}

/// Decisão da leitura de um cofre do PKCS#12.
enum Cofre {
    /// Cofre que não precisa de decifra legada.
    Intacto,
    /// Cofre RC2-40 decifrado.
    Claro(Vec<u8>),
    /// Cofre com cifra que este crate não lê.
    NaoSuportado,
}

/// Um elemento DER: etiqueta, valor e os bytes originais com cabeçalho.
struct Elemento<'a> {
    tag: u8,
    valor: &'a [u8],
    bruto: &'a [u8],
}

/// Cifra de um cofre `encryptedData` do PKCS#12.
struct Cifra<'a> {
    oid: &'a [u8],
    parametros: &'a [u8],
    dados: &'a [u8],
}

/// PFX já separado em cofres e MAC.
struct Partes<'a> {
    auth_safe: &'a [u8],
    cofres: Vec<Elemento<'a>>,
    mac: Option<Elemento<'a>>,
}

/// Reescreve os cofres RC2-40 de `pfx` em claro e mantém os demais cofres.
///
/// Devolve `Ok(None)` quando o PFX não usa RC2-40, `Ok(Some(_))` com o PFX
/// equivalente em cofres `data` e [`ErroCertificado::AlgoritmoNaoSuportado`]
/// para RC2-128, RC4 e 3DES de duas chaves.
pub(crate) fn sem_rc2_40(pfx: &[u8], senha: &str) -> Result<Option<Vec<u8>>, ErroCertificado> {
    match desembrulhar(pfx, senha) {
        Desembrulho::Intacto => Ok(None),
        Desembrulho::Normalizado(normalizado) => Ok(Some(normalizado)),
        Desembrulho::SenhaIncorreta => Err(ErroCertificado::SenhaIncorreta),
        Desembrulho::NaoSuportado => Err(ErroCertificado::AlgoritmoNaoSuportado),
    }
}

fn desembrulhar(pfx: &[u8], senha: &str) -> Desembrulho {
    let Some(partes) = ler_pfx(pfx) else {
        return Desembrulho::Intacto;
    };
    let senha = senha_bmp(senha);
    let mac = partes.mac.as_ref().and_then(|mac| mac_sha1(mac.valor));
    if let Some((comparado, salt, iteracoes)) = mac {
        let chave = kdf_pkcs12(&senha, salt, ID_MAC, iteracoes, TAMANHO_SHA1);
        if !confere(&hmac_sha1(&chave, partes.auth_safe), comparado) {
            return Desembrulho::SenhaIncorreta;
        }
    }
    let mut reescritos = Vec::with_capacity(partes.cofres.len());
    let mut mudou = false;
    for cofre in &partes.cofres {
        match decifrar_cofre(cofre, &senha) {
            Cofre::Intacto => reescritos.push(cofre.bruto.to_vec()),
            Cofre::Claro(conteudo) => {
                reescritos.push(cofre_claro(&conteudo));
                mudou = true;
            }
            Cofre::NaoSuportado => return Desembrulho::NaoSuportado,
        }
    }
    if !mudou {
        return Desembrulho::Intacto;
    }
    Desembrulho::Normalizado(pfx_claro(&sequencia(&reescritos)))
}

fn ler_pfx(pfx: &[u8]) -> Option<Partes<'_>> {
    let externo = elemento(pfx)?.0;
    if externo.tag != TAG_SEQUENCIA {
        return None;
    }
    let mut campos = elementos(externo.valor)?.into_iter();
    let versao = campos.next()?;
    if versao.tag != TAG_INTEIRO || inteiro(versao.valor) != Some(3) {
        return None;
    }
    let auth_info = campos.next()?;
    if auth_info.tag != TAG_SEQUENCIA {
        return None;
    }
    let conteudo = elementos(auth_info.valor)?;
    let tipo = conteudo.first()?;
    if tipo.tag != TAG_OID || tipo.valor != OID_PKCS7_DATA {
        return None;
    }
    let envelope = conteudo.get(1)?;
    if envelope.tag != TAG_CONTEXTO_CONSTRUIDO {
        return None;
    }
    let octetos = elemento(envelope.valor)?.0;
    if octetos.tag != TAG_OCTETOS {
        return None;
    }
    let auth_safe = octetos.valor;
    let raiz = elemento(auth_safe)?.0;
    if raiz.tag != TAG_SEQUENCIA {
        return None;
    }
    Some(Partes {
        auth_safe,
        cofres: elementos(raiz.valor)?,
        mac: campos.next(),
    })
}

fn decifrar_cofre(cofre: &Elemento<'_>, senha: &[u8]) -> Cofre {
    let Some(campos) = elementos(cofre.valor) else {
        return Cofre::Intacto;
    };
    let (Some(tipo), Some(envelope)) = (campos.first(), campos.get(1)) else {
        return Cofre::Intacto;
    };
    if tipo.tag != TAG_OID {
        return Cofre::Intacto;
    }
    if tipo.valor != OID_PKCS7_ENCRYPTED_DATA || envelope.tag != TAG_CONTEXTO_CONSTRUIDO {
        return Cofre::Intacto;
    }
    let Some(cifra) = cifra(envelope.valor) else {
        return Cofre::Intacto;
    };
    if OIDS_PBE_NAO_SUPORTADOS.contains(&cifra.oid) {
        return Cofre::NaoSuportado;
    }
    if cifra.oid != OID_PBE_SHA1_RC2_40 {
        return Cofre::Intacto;
    }
    let Some((salt, iteracoes)) = parametros_pbe(cifra.parametros) else {
        return Cofre::Intacto;
    };
    let Some(claro) = decifrar_rc2_40(senha, salt, iteracoes, cifra.dados) else {
        return Cofre::Intacto;
    };
    Cofre::Claro(claro)
}

fn cifra(envelope: &[u8]) -> Option<Cifra<'_>> {
    let externo = elemento(envelope)?.0;
    if externo.tag != TAG_SEQUENCIA {
        return None;
    }
    let campos = elementos(externo.valor)?;
    let conteudo = campos.get(1)?;
    if conteudo.tag != TAG_SEQUENCIA {
        return None;
    }
    let info = elementos(conteudo.valor)?;
    let algoritmo = info.get(1)?;
    if algoritmo.tag != TAG_SEQUENCIA {
        return None;
    }
    let partes = elementos(algoritmo.valor)?;
    let oid = partes.first()?;
    if oid.tag != TAG_OID {
        return None;
    }
    let dados = info.get(2)?;
    let dados = match dados.tag {
        TAG_CONTEXTO_PRIMITIVO => dados.valor,
        TAG_CONTEXTO_CONSTRUIDO => {
            let interno = elemento(dados.valor)?.0;
            if interno.tag != TAG_OCTETOS {
                return None;
            }
            interno.valor
        }
        _ => return None,
    };
    Some(Cifra {
        oid: oid.valor,
        parametros: partes.get(1).map_or(&[][..], |parte| parte.bruto),
        dados,
    })
}

fn parametros_pbe(parametros: &[u8]) -> Option<(&[u8], usize)> {
    let externo = elemento(parametros)?.0;
    if externo.tag != TAG_SEQUENCIA {
        return None;
    }
    let campos = elementos(externo.valor)?;
    let salt = campos.first()?;
    let iteracoes = campos.get(1)?;
    if salt.tag != TAG_OCTETOS || iteracoes.tag != TAG_INTEIRO {
        return None;
    }
    let iteracoes = inteiro(iteracoes.valor)?;
    if iteracoes == 0 || iteracoes > MAX_ITERACOES {
        return None;
    }
    Some((salt.valor, iteracoes))
}

fn mac_sha1(mac: &[u8]) -> Option<(&[u8], &[u8], usize)> {
    let externo = elemento(mac)?.0;
    if externo.tag != TAG_SEQUENCIA {
        return None;
    }
    let campos = elementos(externo.valor)?;
    let digesto = elemento(campos.first()?.valor)?.0;
    if digesto.tag != TAG_SEQUENCIA {
        return None;
    }
    let partes = elementos(digesto.valor)?;
    let algoritmo = elemento(partes.first()?.valor)?.0;
    if algoritmo.tag != TAG_SEQUENCIA {
        return None;
    }
    let identificador = elementos(algoritmo.valor)?;
    if identificador.first()?.valor != OID_SHA1 {
        return None;
    }
    let comparado = partes.get(1)?;
    let salt = campos.get(1)?;
    if comparado.tag != TAG_OCTETOS || salt.tag != TAG_OCTETOS {
        return None;
    }
    let iteracoes = inteiro(campos.get(2)?.valor)?;
    if iteracoes == 0 || iteracoes > MAX_ITERACOES {
        return None;
    }
    Some((comparado.valor, salt.valor, iteracoes))
}

fn decifrar_rc2_40(senha: &[u8], salt: &[u8], iteracoes: usize, dados: &[u8]) -> Option<Vec<u8>> {
    if dados.is_empty() || !dados.len().is_multiple_of(BLOCO) {
        return None;
    }
    let chave = kdf_pkcs12(senha, salt, ID_CHAVE, iteracoes, CHAVE_RC2_40);
    let iv = kdf_pkcs12(senha, salt, ID_IV, iteracoes, BLOCO);
    let escalonada = chave_rc2(&chave)?;
    let mut anterior = <[u8; BLOCO]>::try_from(iv.as_slice()).ok()?;
    let mut claro = Vec::with_capacity(dados.len());
    for bloco in dados.chunks(BLOCO) {
        let cifrado = <[u8; BLOCO]>::try_from(bloco).ok()?;
        let mut atual = cifrado;
        decifrar_bloco_rc2(&escalonada, &mut atual);
        for (indice, byte) in atual.iter().enumerate() {
            claro.push(*byte ^ anterior[indice]);
        }
        anterior = cifrado;
    }
    let preenchimento = usize::from(*claro.last()?);
    if preenchimento == 0 || preenchimento > BLOCO {
        return None;
    }
    let corte = claro.len() - preenchimento;
    if claro[corte..]
        .iter()
        .any(|byte| usize::from(*byte) != preenchimento)
    {
        return None;
    }
    claro.truncate(corte);
    Some(claro)
}

fn chave_rc2(chave: &[u8]) -> Option<[u16; 64]> {
    if chave.is_empty() || chave.len() > 128 {
        return None;
    }
    let mut buffer = [0_u8; 128];
    buffer[..chave.len()].copy_from_slice(chave);
    for indice in chave.len()..buffer.len() {
        let posicao = buffer[indice - 1].wrapping_add(buffer[indice - chave.len()]);
        buffer[indice] = TABELA_PI[usize::from(posicao)];
    }
    let oitavos = chave.len();
    buffer[128 - oitavos] = TABELA_PI[usize::from(buffer[128 - oitavos])];
    for indice in (0..128 - oitavos).rev() {
        buffer[indice] = TABELA_PI[usize::from(buffer[indice + 1] ^ buffer[indice + oitavos])];
    }
    let mut escalonada = [0_u16; 64];
    for (indice, palavra) in escalonada.iter_mut().enumerate() {
        *palavra = u16::from(buffer[2 * indice]) | (u16::from(buffer[2 * indice + 1]) << 8);
    }
    Some(escalonada)
}

fn decifrar_bloco_rc2(chave: &[u16; 64], bloco: &mut [u8; BLOCO]) {
    let mut r = [
        u16::from(bloco[0]) | (u16::from(bloco[1]) << 8),
        u16::from(bloco[2]) | (u16::from(bloco[3]) << 8),
        u16::from(bloco[4]) | (u16::from(bloco[5]) << 8),
        u16::from(bloco[6]) | (u16::from(bloco[7]) << 8),
    ];
    for rodada in 0..16 {
        let base = 63 - 4 * rodada;
        r[3] = r[3]
            .rotate_right(5)
            .wrapping_sub(chave[base])
            .wrapping_sub(r[2] & r[1])
            .wrapping_sub(!r[2] & r[0]);
        r[2] = r[2]
            .rotate_right(3)
            .wrapping_sub(chave[base - 1])
            .wrapping_sub(r[1] & r[0])
            .wrapping_sub(!r[1] & r[3]);
        r[1] = r[1]
            .rotate_right(2)
            .wrapping_sub(chave[base - 2])
            .wrapping_sub(r[0] & r[3])
            .wrapping_sub(!r[0] & r[2]);
        r[0] = r[0]
            .rotate_right(1)
            .wrapping_sub(chave[base - 3])
            .wrapping_sub(r[3] & r[2])
            .wrapping_sub(!r[3] & r[1]);
        if rodada == 4 || rodada == 10 {
            r[3] = r[3].wrapping_sub(chave[usize::from(r[2] & 63)]);
            r[2] = r[2].wrapping_sub(chave[usize::from(r[1] & 63)]);
            r[1] = r[1].wrapping_sub(chave[usize::from(r[0] & 63)]);
            r[0] = r[0].wrapping_sub(chave[usize::from(r[3] & 63)]);
        }
    }
    for (indice, palavra) in r.iter().enumerate() {
        let bytes = palavra.to_le_bytes();
        bloco[2 * indice] = bytes[0];
        bloco[2 * indice + 1] = bytes[1];
    }
}

fn kdf_pkcs12(senha: &[u8], salt: &[u8], tipo: u8, iteracoes: usize, tamanho: usize) -> Vec<u8> {
    let diversificador = [tipo; V_PKCS12];
    let mut entrada = repetir(salt, multiplo(salt.len()));
    entrada.extend_from_slice(&repetir(senha, multiplo(senha.len())));
    let mut saida = Vec::with_capacity(tamanho + TAMANHO_SHA1);
    while saida.len() < tamanho {
        let mut bloco = Vec::with_capacity(V_PKCS12 + entrada.len());
        bloco.extend_from_slice(&diversificador);
        bloco.extend_from_slice(&entrada);
        let mut resumo = sha1(&bloco);
        for _ in 1..iteracoes {
            resumo = sha1(&resumo);
        }
        saida.extend_from_slice(&resumo);
        let soma = repetir(&resumo, V_PKCS12);
        for parte in entrada.chunks_mut(V_PKCS12) {
            let mut transporte = 1_u16;
            for posicao in (0..parte.len()).rev() {
                let total = u16::from(parte[posicao]) + u16::from(soma[posicao]) + transporte;
                parte[posicao] = total.to_le_bytes()[0];
                transporte = total >> 8;
            }
        }
    }
    saida.truncate(tamanho);
    saida
}

fn multiplo(tamanho: usize) -> usize {
    tamanho.div_ceil(V_PKCS12) * V_PKCS12
}

fn repetir(dados: &[u8], tamanho: usize) -> Vec<u8> {
    if dados.is_empty() || tamanho == 0 {
        return Vec::new();
    }
    dados.iter().copied().cycle().take(tamanho).collect()
}

fn hmac_sha1(chave: &[u8], mensagem: &[u8]) -> [u8; TAMANHO_SHA1] {
    let mut bloco = [0_u8; BLOCO_SHA1];
    if chave.len() > BLOCO_SHA1 {
        bloco[..TAMANHO_SHA1].copy_from_slice(&sha1(chave));
    } else {
        bloco[..chave.len()].copy_from_slice(chave);
    }
    let mut interno = Vec::with_capacity(BLOCO_SHA1 + mensagem.len());
    interno.extend(bloco.iter().map(|byte| *byte ^ 0x36));
    interno.extend_from_slice(mensagem);
    let resumo = sha1(&interno);
    let mut externo = Vec::with_capacity(BLOCO_SHA1 + TAMANHO_SHA1);
    externo.extend(bloco.iter().map(|byte| *byte ^ 0x5c));
    externo.extend_from_slice(&resumo);
    sha1(&externo)
}

fn sha1(dados: &[u8]) -> [u8; TAMANHO_SHA1] {
    let mut estado = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut mensagem = dados.to_vec();
    let bits = (dados.len() as u64).wrapping_mul(8);
    mensagem.push(0x80);
    while mensagem.len() % BLOCO_SHA1 != BLOCO_SHA1 - 8 {
        mensagem.push(0);
    }
    mensagem.extend_from_slice(&bits.to_be_bytes());
    for bloco in mensagem.chunks(BLOCO_SHA1) {
        let mut palavras = [0_u32; 80];
        for (indice, palavra) in palavras.iter_mut().take(16).enumerate() {
            let inicio = 4 * indice;
            *palavra = u32::from_be_bytes([
                bloco[inicio],
                bloco[inicio + 1],
                bloco[inicio + 2],
                bloco[inicio + 3],
            ]);
        }
        for indice in 16..80 {
            let a3 = palavras[indice - 3];
            let a8 = palavras[indice - 8];
            let a14 = palavras[indice - 14];
            let a16 = palavras[indice - 16];
            palavras[indice] = (a3 ^ a8 ^ a14 ^ a16).rotate_left(1);
        }
        let mut a = estado[0];
        let mut b = estado[1];
        let mut c = estado[2];
        let mut d = estado[3];
        let mut e = estado[4];
        for (indice, palavra) in palavras.iter().enumerate() {
            let (funcao, constante) = match indice {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let total = a
                .rotate_left(5)
                .wrapping_add(funcao)
                .wrapping_add(e)
                .wrapping_add(constante)
                .wrapping_add(*palavra);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = total;
        }
        estado[0] = estado[0].wrapping_add(a);
        estado[1] = estado[1].wrapping_add(b);
        estado[2] = estado[2].wrapping_add(c);
        estado[3] = estado[3].wrapping_add(d);
        estado[4] = estado[4].wrapping_add(e);
    }
    let mut resumo = [0_u8; TAMANHO_SHA1];
    for (indice, palavra) in estado.iter().enumerate() {
        resumo[4 * indice..4 * indice + 4].copy_from_slice(&palavra.to_be_bytes());
    }
    resumo
}

fn senha_bmp(senha: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 * senha.len() + 2);
    for unidade in senha.encode_utf16() {
        bytes.extend_from_slice(&unidade.to_be_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn confere(calculado: &[u8], esperado: &[u8]) -> bool {
    if calculado.len() != esperado.len() {
        return false;
    }
    let mut diferenca = 0_u8;
    for (primeiro, segundo) in calculado.iter().zip(esperado) {
        diferenca |= *primeiro ^ *segundo;
    }
    diferenca == 0
}

fn cofre_claro(conteudo: &[u8]) -> Vec<u8> {
    let mut corpo = der(TAG_OID, OID_PKCS7_DATA);
    corpo.extend_from_slice(&der(TAG_CONTEXTO_CONSTRUIDO, &der(TAG_OCTETOS, conteudo)));
    der(TAG_SEQUENCIA, &corpo)
}

fn pfx_claro(auth_safe: &[u8]) -> Vec<u8> {
    let mut info = der(TAG_OID, OID_PKCS7_DATA);
    info.extend_from_slice(&der(TAG_CONTEXTO_CONSTRUIDO, &der(TAG_OCTETOS, auth_safe)));
    let mut corpo = der(TAG_INTEIRO, &[0x03]);
    corpo.extend_from_slice(&der(TAG_SEQUENCIA, &info));
    der(TAG_SEQUENCIA, &corpo)
}

fn sequencia(itens: &[Vec<u8>]) -> Vec<u8> {
    let mut corpo = Vec::new();
    for item in itens {
        corpo.extend_from_slice(item);
    }
    der(TAG_SEQUENCIA, &corpo)
}

fn der(tag: u8, valor: &[u8]) -> Vec<u8> {
    let mut saida = Vec::with_capacity(valor.len() + 6);
    saida.push(tag);
    if valor.len() < 0x80 {
        saida.push(valor.len() as u8);
    } else {
        let bytes = valor.len().to_be_bytes();
        let inicio = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        saida.push(0x80 | (bytes.len() - inicio) as u8);
        saida.extend_from_slice(&bytes[inicio..]);
    }
    saida.extend_from_slice(valor);
    saida
}

fn inteiro(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || bytes.len() > MAX_COMPRIMENTO {
        return None;
    }
    Some(
        bytes
            .iter()
            .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte)),
    )
}

fn elementos(mut dados: &[u8]) -> Option<Vec<Elemento<'_>>> {
    let mut itens = Vec::new();
    while !dados.is_empty() {
        let (item, resto) = elemento(dados)?;
        itens.push(item);
        dados = resto;
    }
    Some(itens)
}

fn elemento(dados: &[u8]) -> Option<(Elemento<'_>, &[u8])> {
    let tag = *dados.first()?;
    let primeiro = *dados.get(1)?;
    let (tamanho, cabecalho) = match primeiro {
        0x80 => return None,
        curto if curto < 0x80 => (usize::from(curto), 2),
        longo => {
            let bytes = usize::from(longo & 0x7f);
            if bytes > MAX_COMPRIMENTO {
                return None;
            }
            let campo = dados.get(2..2 + bytes)?;
            let tamanho = campo
                .iter()
                .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte));
            (tamanho, 2 + bytes)
        }
    };
    let fim = cabecalho.checked_add(tamanho)?;
    let valor = dados.get(cabecalho..fim)?;
    Some((
        Elemento {
            tag,
            valor,
            bruto: dados.get(..fim)?,
        },
        dados.get(fim..)?,
    ))
}
