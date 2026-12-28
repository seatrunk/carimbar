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
//! O MAC SHA-1 ou SHA-256 do PKCS#12 é conferido antes da decifra; um `MacData`
//! malformado ou com resumo não suportado mantém o PFX intacto, sem reescrevê-lo.
//! Cifras que este crate não lê (RC2-128, RC4 e 3DES de duas chaves) não são
//! aceitas: a importação termina em [`ErroCertificado::AlgoritmoNaoSuportado`].

use crate::cert::erro::ErroCertificado;
use ring::{digest, hmac};
use zeroize::{Zeroize, Zeroizing};

const OID_PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_PKCS7_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_PBE_SHA1_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];
const OID_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const OID_PKCS8_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OIDS_PBE_NAO_SUPORTADOS: [&[u8]; 4] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x01],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x02],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x04],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05],
];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

const TAG_INTEIRO: u8 = 0x02;
const TAG_OCTETOS: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCIA: u8 = 0x30;
const TAG_CONJUNTO: u8 = 0x31;
const TAG_CONTEXTO_PRIMITIVO: u8 = 0x80;
const TAG_CONTEXTO_CONSTRUIDO: u8 = 0xa0;

const CHAVE_RC2_40: usize = 5;
const BLOCO: usize = 8;
const TAMANHO_SHA1: usize = 20;
const TAMANHO_SHA256: usize = 32;
const V_PKCS12: usize = 64;
const ID_CHAVE: u8 = 1;
const ID_IV: u8 = 2;
const ID_MAC: u8 = 3;
const MAX_ITERACOES: usize = 1_000_000;
const MAX_ITERACOES_TOTAL: usize = 2_000_000;
const MAX_SALT: usize = 64;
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

/// Algoritmo de resumo aceito no MAC e no KDF do PKCS#12.
#[derive(Clone, Copy)]
enum AlgoritmoResumo {
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl AlgoritmoResumo {
    fn de_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA1 {
            Some(Self::Sha1)
        } else if oid == OID_SHA256 {
            Some(Self::Sha256)
        } else {
            None
        }
    }

    fn tamanho(self) -> usize {
        match self {
            Self::Sha1 => TAMANHO_SHA1,
            Self::Sha256 => TAMANHO_SHA256,
        }
    }
}

/// Decisão da leitura de um PFX legado.
enum Desembrulho {
    /// O PFX não usa RC2-40; nada a reescrever.
    Intacto,
    /// O PFX foi reescrito com os cofres RC2-40 em claro.
    Normalizado(Zeroizing<Vec<u8>>),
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
    Claro(Zeroizing<Vec<u8>>),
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

/// Campos verificáveis do `MacData` do PKCS#12.
struct DadosMac<'a> {
    algoritmo: AlgoritmoResumo,
    comparado: &'a [u8],
    salt: &'a [u8],
    iteracoes: usize,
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
pub(crate) fn sem_rc2_40(
    pfx: &[u8],
    senha: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, ErroCertificado> {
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
    let Some(mac) = partes.mac.as_ref() else {
        return Desembrulho::Intacto;
    };
    let senha = senha_bmp(senha);
    let mut orcamento = MAX_ITERACOES_TOTAL;
    match verificar_mac(mac, partes.auth_safe, senha.as_slice(), &mut orcamento) {
        Some(true) => {}
        Some(false) => return Desembrulho::SenhaIncorreta,
        None => return Desembrulho::Intacto,
    }
    let mut reescritos: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(partes.cofres.len());
    let mut mudou = false;
    for cofre in &partes.cofres {
        match decifrar_cofre(cofre, senha.as_slice(), &mut orcamento) {
            Cofre::Intacto => reescritos.push(Zeroizing::new(cofre.bruto.to_vec())),
            Cofre::Claro(conteudo) => {
                reescritos.push(cofre_claro(conteudo.as_slice()));
                mudou = true;
            }
            Cofre::NaoSuportado => return Desembrulho::NaoSuportado,
        }
    }
    if !mudou {
        return Desembrulho::Intacto;
    }
    let auth_safe = sequencia(&reescritos);
    Desembrulho::Normalizado(pfx_claro(auth_safe.as_slice()))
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

fn consumir_orcamento(orcamento: &mut usize, custo: usize) -> bool {
    let Some(restante) = orcamento.checked_sub(custo) else {
        return false;
    };
    *orcamento = restante;
    true
}

fn decifrar_cofre(cofre: &Elemento<'_>, senha: &[u8], orcamento: &mut usize) -> Cofre {
    let Some(campos) = elementos(cofre.valor) else {
        return Cofre::Intacto;
    };
    let (Some(tipo), Some(envelope)) = (campos.first(), campos.get(1)) else {
        return Cofre::Intacto;
    };
    if tipo.tag != TAG_OID {
        return Cofre::Intacto;
    }
    if tipo.valor == OID_PKCS7_DATA {
        return reescrever_sacos(envelope, senha, orcamento);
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
    let Some(custo) = iteracoes.checked_mul(2) else {
        return Cofre::Intacto;
    };
    if !consumir_orcamento(orcamento, custo) {
        return Cofre::Intacto;
    }
    let Some(claro) = decifrar_rc2_40(senha, salt, iteracoes, cifra.dados) else {
        return Cofre::Intacto;
    };
    Cofre::Claro(claro)
}

fn reescrever_sacos(envelope: &Elemento<'_>, senha: &[u8], orcamento: &mut usize) -> Cofre {
    if envelope.tag != TAG_CONTEXTO_CONSTRUIDO {
        return Cofre::Intacto;
    }
    let Some((octetos, resto)) = elemento(envelope.valor) else {
        return Cofre::Intacto;
    };
    if !resto.is_empty() || octetos.tag != TAG_OCTETOS {
        return Cofre::Intacto;
    }
    let Some((raiz, resto)) = elemento(octetos.valor) else {
        return Cofre::Intacto;
    };
    if !resto.is_empty() || raiz.tag != TAG_SEQUENCIA {
        return Cofre::Intacto;
    }
    let Some(sacos) = elementos(raiz.valor) else {
        return Cofre::Intacto;
    };
    let mut reescritos: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(sacos.len());
    let mut mudou = false;
    for saco in &sacos {
        if saco.tag != TAG_SEQUENCIA {
            return Cofre::Intacto;
        }
        let Some(campos) = elementos(saco.valor) else {
            return Cofre::Intacto;
        };
        let (Some(identificador), Some(valor)) = (campos.first(), campos.get(1)) else {
            return Cofre::Intacto;
        };
        if identificador.tag != TAG_OID || valor.tag != TAG_CONTEXTO_CONSTRUIDO {
            return Cofre::Intacto;
        }
        if identificador.valor != OID_PKCS8_SHROUDED_KEY_BAG {
            reescritos.push(Zeroizing::new(saco.bruto.to_vec()));
            continue;
        }
        let Some(cifra) = cifra_chave(valor.valor) else {
            return Cofre::Intacto;
        };
        if OIDS_PBE_NAO_SUPORTADOS.contains(&cifra.oid) {
            return Cofre::NaoSuportado;
        }
        if cifra.oid != OID_PBE_SHA1_RC2_40 {
            reescritos.push(Zeroizing::new(saco.bruto.to_vec()));
            continue;
        }
        let Some((salt, iteracoes)) = parametros_pbe(cifra.parametros) else {
            return Cofre::Intacto;
        };
        let Some(custo) = iteracoes.checked_mul(2) else {
            return Cofre::Intacto;
        };
        if !consumir_orcamento(orcamento, custo) {
            return Cofre::Intacto;
        }
        let Some(claro) = decifrar_rc2_40(senha, salt, iteracoes, cifra.dados) else {
            return Cofre::Intacto;
        };
        let atributos = match campos.get(2) {
            Some(atributos) if atributos.tag == TAG_CONJUNTO => Some(atributos.bruto),
            Some(_) => return Cofre::Intacto,
            None => None,
        };
        let oid = der(TAG_OID, OID_KEY_BAG);
        let mut valor_claro = Zeroizing::new(der(TAG_CONTEXTO_CONSTRUIDO, claro.as_slice()));
        let total = oid.len() + valor_claro.len() + atributos.map_or(0, <[u8]>::len);
        let mut corpo = Zeroizing::new(Vec::with_capacity(total));
        corpo.extend_from_slice(&oid);
        corpo.extend_from_slice(valor_claro.as_slice());
        valor_claro.zeroize();
        if let Some(atributos) = atributos {
            corpo.extend_from_slice(atributos);
        }
        reescritos.push(Zeroizing::new(der(TAG_SEQUENCIA, corpo.as_slice())));
        mudou = true;
    }
    if !mudou {
        return Cofre::Intacto;
    }
    Cofre::Claro(sequencia(&reescritos))
}

fn cifra_chave(conteudo: &[u8]) -> Option<Cifra<'_>> {
    let externo = elemento(conteudo)?.0;
    if externo.tag != TAG_SEQUENCIA {
        return None;
    }
    let campos = elementos(externo.valor)?;
    let algoritmo = campos.first()?;
    if algoritmo.tag != TAG_SEQUENCIA {
        return None;
    }
    let partes = elementos(algoritmo.valor)?;
    let oid = partes.first()?;
    if oid.tag != TAG_OID {
        return None;
    }
    let dados = campos.get(1)?;
    if dados.tag != TAG_OCTETOS {
        return None;
    }
    Some(Cifra {
        oid: oid.valor,
        parametros: partes.get(1).map_or(&[][..], |parte| parte.bruto),
        dados: dados.valor,
    })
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
    if salt.tag != TAG_OCTETOS || salt.valor.len() > MAX_SALT || iteracoes.tag != TAG_INTEIRO {
        return None;
    }
    let iteracoes = inteiro(iteracoes.valor)?;
    if iteracoes == 0 || iteracoes > MAX_ITERACOES {
        return None;
    }
    Some((salt.valor, iteracoes))
}

fn parametros_mac<'a>(mac: &Elemento<'a>) -> Option<DadosMac<'a>> {
    if mac.tag != TAG_SEQUENCIA {
        return None;
    }
    let campos = elementos(mac.valor)?;
    let digesto = campos.first()?;
    if digesto.tag != TAG_SEQUENCIA {
        return None;
    }
    let partes = elementos(digesto.valor)?;
    let algoritmo = partes.first()?;
    if algoritmo.tag != TAG_SEQUENCIA {
        return None;
    }
    let identificador = elementos(algoritmo.valor)?;
    let oid = identificador.first()?;
    if oid.tag != TAG_OID {
        return None;
    }
    let algoritmo = AlgoritmoResumo::de_oid(oid.valor)?;
    let comparado = partes.get(1)?;
    let salt = campos.get(1)?;
    if comparado.tag != TAG_OCTETOS
        || salt.tag != TAG_OCTETOS
        || salt.valor.len() > MAX_SALT
        || comparado.valor.len() != algoritmo.tamanho()
    {
        return None;
    }
    let iteracoes = match campos.get(2) {
        Some(iteracoes) => {
            if iteracoes.tag != TAG_INTEIRO {
                return None;
            }
            inteiro(iteracoes.valor)?
        }
        None => 1,
    };
    if iteracoes == 0 || iteracoes > MAX_ITERACOES {
        return None;
    }
    Some(DadosMac {
        algoritmo,
        comparado: comparado.valor,
        salt: salt.valor,
        iteracoes,
    })
}

fn verificar_mac(
    mac: &Elemento<'_>,
    auth_safe: &[u8],
    senha: &[u8],
    orcamento: &mut usize,
) -> Option<bool> {
    let dados = parametros_mac(mac)?;
    if !consumir_orcamento(orcamento, dados.iteracoes) {
        return None;
    }
    let chave = kdf_pkcs12(
        senha,
        dados.salt,
        ID_MAC,
        dados.iteracoes,
        dados.algoritmo.tamanho(),
        dados.algoritmo,
    );
    let chave = chave_hmac(dados.algoritmo, chave.as_slice());
    Some(hmac::verify(&chave, auth_safe, dados.comparado).is_ok())
}

fn chave_hmac(algoritmo: AlgoritmoResumo, chave: &[u8]) -> hmac::Key {
    match algoritmo {
        AlgoritmoResumo::Sha1 => hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, chave),
        AlgoritmoResumo::Sha256 => hmac::Key::new(hmac::HMAC_SHA256, chave),
    }
}

fn decifrar_rc2_40(
    senha: &[u8],
    salt: &[u8],
    iteracoes: usize,
    dados: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if dados.is_empty() || !dados.len().is_multiple_of(BLOCO) {
        return None;
    }
    let chave = kdf_pkcs12(
        senha,
        salt,
        ID_CHAVE,
        iteracoes,
        CHAVE_RC2_40,
        AlgoritmoResumo::Sha1,
    );
    let iv = kdf_pkcs12(senha, salt, ID_IV, iteracoes, BLOCO, AlgoritmoResumo::Sha1);
    let escalonada = chave_rc2(chave.as_slice())?;
    let mut anterior = Zeroizing::new(<[u8; BLOCO]>::try_from(iv.as_slice()).ok()?);
    let mut claro = Zeroizing::new(Vec::with_capacity(dados.len()));
    for bloco in dados.chunks(BLOCO) {
        let cifrado = <[u8; BLOCO]>::try_from(bloco).ok()?;
        let mut atual = cifrado;
        decifrar_bloco_rc2(&escalonada, &mut atual);
        for (indice, byte) in atual.iter().enumerate() {
            claro.push(*byte ^ anterior[indice]);
        }
        anterior = Zeroizing::new(cifrado);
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

fn chave_rc2(chave: &[u8]) -> Option<Zeroizing<[u16; 64]>> {
    if chave.is_empty() || chave.len() > 128 {
        return None;
    }
    let mut buffer = Zeroizing::new([0_u8; 128]);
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
    let mut escalonada = Zeroizing::new([0_u16; 64]);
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

fn kdf_pkcs12(
    senha: &[u8],
    salt: &[u8],
    tipo: u8,
    iteracoes: usize,
    tamanho: usize,
    algoritmo: AlgoritmoResumo,
) -> Zeroizing<Vec<u8>> {
    let diversificador = [tipo; V_PKCS12];
    let mut entrada = Zeroizing::new(repetir(salt, multiplo(salt.len())));
    let senha_repetida = Zeroizing::new(repetir(senha, multiplo(senha.len())));
    entrada.extend_from_slice(&senha_repetida);
    let mut saida = Zeroizing::new(Vec::with_capacity(tamanho + algoritmo.tamanho()));
    while saida.len() < tamanho {
        let mut bloco = Zeroizing::new(Vec::with_capacity(V_PKCS12 + entrada.len()));
        bloco.extend_from_slice(&diversificador);
        bloco.extend_from_slice(&entrada);
        let mut resumo = resumir(algoritmo, bloco.as_slice());
        for _ in 1..iteracoes {
            resumo = resumir(algoritmo, resumo.as_slice());
        }
        saida.extend_from_slice(resumo.as_slice());
        let soma = Zeroizing::new(repetir(resumo.as_slice(), V_PKCS12));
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

fn resumir(algoritmo: AlgoritmoResumo, dados: &[u8]) -> Zeroizing<Vec<u8>> {
    let resumo = match algoritmo {
        AlgoritmoResumo::Sha1 => digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, dados),
        AlgoritmoResumo::Sha256 => digest::digest(&digest::SHA256, dados),
    };
    Zeroizing::new(resumo.as_ref().to_vec())
}

fn senha_bmp(senha: &str) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(2 * senha.len() + 2));
    for unidade in senha.encode_utf16() {
        bytes.extend_from_slice(&unidade.to_be_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn cofre_claro(conteudo: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut octetos = Zeroizing::new(der(TAG_OCTETOS, conteudo));
    let mut envelope = Zeroizing::new(der(TAG_CONTEXTO_CONSTRUIDO, octetos.as_slice()));
    let oid = der(TAG_OID, OID_PKCS7_DATA);
    let mut corpo = Zeroizing::new(Vec::with_capacity(oid.len() + envelope.len()));
    corpo.extend_from_slice(&oid);
    octetos.zeroize();
    corpo.extend_from_slice(envelope.as_slice());
    envelope.zeroize();
    Zeroizing::new(der(TAG_SEQUENCIA, corpo.as_slice()))
}

fn pfx_claro(auth_safe: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut octetos = Zeroizing::new(der(TAG_OCTETOS, auth_safe));
    let mut envelope = Zeroizing::new(der(TAG_CONTEXTO_CONSTRUIDO, octetos.as_slice()));
    let oid = der(TAG_OID, OID_PKCS7_DATA);
    let mut info = Zeroizing::new(Vec::with_capacity(oid.len() + envelope.len()));
    info.extend_from_slice(&oid);
    octetos.zeroize();
    info.extend_from_slice(envelope.as_slice());
    envelope.zeroize();
    let auth_info = Zeroizing::new(der(TAG_SEQUENCIA, info.as_slice()));
    let versao = der(TAG_INTEIRO, &[0x03]);
    let mut corpo = Zeroizing::new(Vec::with_capacity(versao.len() + auth_info.len()));
    corpo.extend_from_slice(&versao);
    corpo.extend_from_slice(auth_info.as_slice());
    Zeroizing::new(der(TAG_SEQUENCIA, corpo.as_slice()))
}

fn sequencia(itens: &[Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    let total = itens.iter().map(|item| item.len()).sum();
    let mut corpo = Zeroizing::new(Vec::with_capacity(total));
    for item in itens {
        corpo.extend_from_slice(item.as_slice());
    }
    Zeroizing::new(der(TAG_SEQUENCIA, corpo.as_slice()))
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

#[cfg(test)]
mod testes {
    use super::*;

    const SENHA_TESTE: &str = "senha-mac-legado";
    const AUTH_SAFE: &[u8] = &[0x30, 0x00];
    const SALT: [u8; 8] = [7, 6, 5, 4, 3, 2, 1, 0];

    fn oid_do_algoritmo(algoritmo: AlgoritmoResumo) -> &'static [u8] {
        match algoritmo {
            AlgoritmoResumo::Sha1 => OID_SHA1,
            AlgoritmoResumo::Sha256 => OID_SHA256,
        }
    }

    fn mac_data_com_oid(oid: &[u8], iteracoes: Option<usize>, digest: &[u8]) -> Vec<u8> {
        let algoritmo = der(TAG_SEQUENCIA, &der(TAG_OID, oid));
        let mut corpo_digesto = algoritmo;
        corpo_digesto.extend_from_slice(&der(TAG_OCTETOS, digest));
        let mut corpo = der(TAG_SEQUENCIA, &corpo_digesto);
        corpo.extend_from_slice(&der(TAG_OCTETOS, &SALT));
        if let Some(iteracoes) = iteracoes {
            let bytes = u32::try_from(iteracoes).expect("iterações").to_be_bytes();
            let inicio = bytes
                .iter()
                .position(|byte| *byte != 0)
                .unwrap_or(bytes.len() - 1);
            corpo.extend_from_slice(&der(TAG_INTEIRO, &bytes[inicio..]));
        }
        der(TAG_SEQUENCIA, &corpo)
    }

    fn mac_data(algoritmo: AlgoritmoResumo, iteracoes: Option<usize>, digest: &[u8]) -> Vec<u8> {
        mac_data_com_oid(oid_do_algoritmo(algoritmo), iteracoes, digest)
    }

    fn digest_esperado(algoritmo: AlgoritmoResumo, iteracoes: usize) -> Vec<u8> {
        let senha = senha_bmp(SENHA_TESTE);
        let chave = kdf_pkcs12(
            senha.as_slice(),
            &SALT,
            ID_MAC,
            iteracoes,
            algoritmo.tamanho(),
            algoritmo,
        );
        let chave = chave_hmac(algoritmo, chave.as_slice());
        hmac::sign(&chave, AUTH_SAFE).as_ref().to_vec()
    }

    fn elemento_mac(mac: &[u8]) -> Elemento<'_> {
        elemento(mac).expect("MacData DER").0
    }

    fn pfx_com_mac(auth_safe: &[u8], mac: Option<&[u8]>) -> Vec<u8> {
        let octetos = der(TAG_OCTETOS, auth_safe);
        let envelope = der(TAG_CONTEXTO_CONSTRUIDO, &octetos);
        let mut info = der(TAG_OID, OID_PKCS7_DATA);
        info.extend_from_slice(&envelope);
        let auth_info = der(TAG_SEQUENCIA, &info);
        let mut corpo = der(TAG_INTEIRO, &[0x03]);
        corpo.extend_from_slice(&auth_info);
        if let Some(mac) = mac {
            corpo.extend_from_slice(mac);
        }
        der(TAG_SEQUENCIA, &corpo)
    }

    #[test]
    fn mac_sem_iteracoes_usa_default_um() {
        for algoritmo in [AlgoritmoResumo::Sha1, AlgoritmoResumo::Sha256] {
            let digest = digest_esperado(algoritmo, 1);
            let mac = mac_data(algoritmo, None, &digest);
            let elemento = elemento_mac(&mac);
            let dados = parametros_mac(&elemento).expect("MacData válido");
            assert_eq!(dados.iteracoes, 1);
            let senha = senha_bmp(SENHA_TESTE);
            let mut orcamento = MAX_ITERACOES_TOTAL;
            assert_eq!(
                verificar_mac(&elemento, AUTH_SAFE, senha.as_slice(), &mut orcamento),
                Some(true)
            );
            assert_eq!(orcamento, MAX_ITERACOES_TOTAL - 1);
            let errada = senha_bmp("outra-senha");
            let mut orcamento = MAX_ITERACOES_TOTAL;
            assert_eq!(
                verificar_mac(&elemento, AUTH_SAFE, errada.as_slice(), &mut orcamento),
                Some(false)
            );
        }
    }

    #[test]
    fn mac_adulterado_nao_confere() {
        let senha = senha_bmp(SENHA_TESTE);
        for algoritmo in [AlgoritmoResumo::Sha1, AlgoritmoResumo::Sha256] {
            let mut digest = digest_esperado(algoritmo, 1);
            digest[0] ^= 0x01;
            let mac = mac_data(algoritmo, Some(1), &digest);
            let elemento = elemento_mac(&mac);
            let mut orcamento = MAX_ITERACOES_TOTAL;
            assert_eq!(
                verificar_mac(&elemento, AUTH_SAFE, senha.as_slice(), &mut orcamento),
                Some(false)
            );
        }
    }

    #[test]
    fn mac_malformado_nao_e_aceito() {
        let digest = digest_esperado(AlgoritmoResumo::Sha1, 1);
        let senha = senha_bmp(SENHA_TESTE);
        let der_vazio = der(TAG_SEQUENCIA, &[]);
        let vazio = elemento_mac(&der_vazio);
        assert!(parametros_mac(&vazio).is_none());
        let mut orcamento = MAX_ITERACOES_TOTAL;
        assert_eq!(
            verificar_mac(&vazio, AUTH_SAFE, senha.as_slice(), &mut orcamento),
            None
        );
        let oid_desconhecido = mac_data_com_oid(OID_PBE_SHA1_RC2_40, None, &digest);
        let elemento = elemento_mac(&oid_desconhecido);
        assert_eq!(
            verificar_mac(&elemento, AUTH_SAFE, senha.as_slice(), &mut orcamento),
            None
        );
        let digest_curto = mac_data(AlgoritmoResumo::Sha1, None, &digest[..10]);
        let elemento = elemento_mac(&digest_curto);
        assert_eq!(
            verificar_mac(&elemento, AUTH_SAFE, senha.as_slice(), &mut orcamento),
            None
        );
        let iteracoes_zero = mac_data(AlgoritmoResumo::Sha1, Some(0), &digest);
        let elemento = elemento_mac(&iteracoes_zero);
        assert_eq!(
            verificar_mac(&elemento, AUTH_SAFE, senha.as_slice(), &mut orcamento),
            None
        );
    }

    #[test]
    fn desembrulho_recusa_digest_adulterado() {
        let digest = digest_esperado(AlgoritmoResumo::Sha1, 1);
        let mac = mac_data(AlgoritmoResumo::Sha1, Some(1), &digest);
        let valido = pfx_com_mac(AUTH_SAFE, Some(&mac));
        assert!(matches!(
            desembrulhar(&valido, SENHA_TESTE),
            Desembrulho::Intacto
        ));
        let mut adulterado = digest;
        adulterado[0] ^= 0x01;
        let mac = mac_data(AlgoritmoResumo::Sha1, Some(1), &adulterado);
        let pfx = pfx_com_mac(AUTH_SAFE, Some(&mac));
        assert!(matches!(
            desembrulhar(&pfx, SENHA_TESTE),
            Desembrulho::SenhaIncorreta
        ));
    }

    #[test]
    fn desembrulho_sem_mac_data_fica_intacto() {
        let pfx = pfx_com_mac(AUTH_SAFE, None);
        assert!(matches!(
            desembrulhar(&pfx, SENHA_TESTE),
            Desembrulho::Intacto
        ));
    }

    #[test]
    fn orcamento_e_salt_respeitam_limites_exatos() {
        let mut orcamento = 10;
        assert!(consumir_orcamento(&mut orcamento, 10));
        assert_eq!(orcamento, 0);
        assert!(!consumir_orcamento(&mut orcamento, 1));

        // Salt no limite exato (MAX_SALT = 64) passa; 65 falha em PBE e em MAC.
        let pbe_limite = |tam_salt: usize| {
            let mut corpo = der(TAG_OCTETOS, &vec![0xaa; tam_salt]);
            corpo.extend_from_slice(&der(TAG_INTEIRO, &[1]));
            der(TAG_SEQUENCIA, &corpo)
        };
        assert!(parametros_pbe(&pbe_limite(MAX_SALT)).is_some());
        assert!(parametros_pbe(&pbe_limite(MAX_SALT + 1)).is_none());

        let mac_com_salt = |tam_salt: usize| {
            let mut alg = der(TAG_OID, OID_SHA1);
            alg.extend_from_slice(&[0x05, 0x00]);
            let mut dig = der(TAG_SEQUENCIA, &alg);
            dig.extend_from_slice(&der(TAG_OCTETOS, &[0x11; TAMANHO_SHA1]));
            let mut corpo = der(TAG_SEQUENCIA, &dig);
            corpo.extend_from_slice(&der(TAG_OCTETOS, &vec![0xbb; tam_salt]));
            corpo.extend_from_slice(&der(TAG_INTEIRO, &[1]));
            der(TAG_SEQUENCIA, &corpo)
        };
        let ok_der = mac_com_salt(MAX_SALT);
        assert!(parametros_mac(&elemento_mac(&ok_der)).is_some());
        let grande_der = mac_com_salt(MAX_SALT + 1);
        assert!(parametros_mac(&elemento_mac(&grande_der)).is_none());

        // verificar_mac recusa quando orçamento não cobre as iterações do MAC.
        let digest = digest_esperado(AlgoritmoResumo::Sha1, 1);
        let mac = mac_data(AlgoritmoResumo::Sha1, Some(1), &digest);
        let elem = elemento_mac(&mac);
        let senha = senha_bmp(SENHA_TESTE);
        let mut zerado = 0;
        assert_eq!(
            verificar_mac(&elem, AUTH_SAFE, senha.as_slice(), &mut zerado),
            None
        );
    }

    #[test]
    fn decifrar_cofre_e_sacos_respeitam_orcamento_e_exigem_mac() {
        let senha = senha_bmp(SENHA_TESTE);
        let bloco_valido = (0_u32..4096)
            .map(|n| {
                let mut bloco = [0_u8; BLOCO];
                bloco[..4].copy_from_slice(&n.to_le_bytes());
                bloco
            })
            .find(|bloco| decifrar_rc2_40(senha.as_slice(), &SALT, 1, bloco).is_some())
            .expect("bloco RC2-40 com padding PKCS#7 válido");

        let mut pbe_params = der(TAG_OCTETOS, &SALT);
        pbe_params.extend_from_slice(&der(TAG_INTEIRO, &[1]));
        let mut alg_id = der(TAG_OID, OID_PBE_SHA1_RC2_40);
        alg_id.extend_from_slice(&der(TAG_SEQUENCIA, &pbe_params));
        let alg_seq = der(TAG_SEQUENCIA, &alg_id);

        let mut enc_info = der(TAG_OID, OID_PKCS7_DATA);
        enc_info.extend_from_slice(&alg_seq);
        enc_info.extend_from_slice(&der(TAG_CONTEXTO_PRIMITIVO, &bloco_valido));
        let mut enc_data = der(TAG_INTEIRO, &[0]);
        enc_data.extend_from_slice(&der(TAG_SEQUENCIA, &enc_info));
        let mut cofre_enc = der(TAG_OID, OID_PKCS7_ENCRYPTED_DATA);
        cofre_enc.extend_from_slice(&der(
            TAG_CONTEXTO_CONSTRUIDO,
            &der(TAG_SEQUENCIA, &enc_data),
        ));
        let cofre_enc_der = der(TAG_SEQUENCIA, &cofre_enc);

        let cofre_elem = elemento(&cofre_enc_der).expect("cofre DER").0;
        let mut sem_orcamento = 1;
        assert!(matches!(
            decifrar_cofre(&cofre_elem, senha.as_slice(), &mut sem_orcamento),
            Cofre::Intacto
        ));
        assert_eq!(sem_orcamento, 1);

        let mut orcamento_exato = 2;
        assert!(matches!(
            decifrar_cofre(&cofre_elem, senha.as_slice(), &mut orcamento_exato),
            Cofre::Claro(_)
        ));
        assert_eq!(orcamento_exato, 0);

        // Shrouded key bag com orçamento insuficiente permanece Intacto e com orçamento exato decifra.
        let mut epki = alg_seq;
        epki.extend_from_slice(&der(TAG_OCTETOS, &bloco_valido));
        let mut bag = der(TAG_OID, OID_PKCS8_SHROUDED_KEY_BAG);
        bag.extend_from_slice(&der(TAG_CONTEXTO_CONSTRUIDO, &der(TAG_SEQUENCIA, &epki)));
        let safe_contents = der(TAG_SEQUENCIA, &der(TAG_SEQUENCIA, &bag));
        let mut cofre_data = der(TAG_OID, OID_PKCS7_DATA);
        cofre_data.extend_from_slice(&der(
            TAG_CONTEXTO_CONSTRUIDO,
            &der(TAG_OCTETOS, &safe_contents),
        ));
        let cofre_data_der = der(TAG_SEQUENCIA, &cofre_data);
        let cofre_data_elem = elemento(&cofre_data_der).expect("cofre data DER").0;
        let mut sem_orcamento_saco = 1;
        assert!(matches!(
            decifrar_cofre(&cofre_data_elem, senha.as_slice(), &mut sem_orcamento_saco),
            Cofre::Intacto
        ));
        assert_eq!(sem_orcamento_saco, 1);

        let mut orcamento_saco = 2;
        assert!(matches!(
            decifrar_cofre(&cofre_data_elem, senha.as_slice(), &mut orcamento_saco),
            Cofre::Claro(_)
        ));
        assert_eq!(orcamento_saco, 0);

        // PFX com cofre RC2-40 mas sem MacData fica Intacto (não decifra sem autenticar).
        let auth_safe = der(TAG_SEQUENCIA, &cofre_enc_der);
        let pfx_sem_mac = pfx_com_mac(&auth_safe, None);
        assert!(matches!(
            desembrulhar(&pfx_sem_mac, SENHA_TESTE),
            Desembrulho::Intacto
        ));
    }
}
