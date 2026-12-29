//! Datas e horas do leiaute NFS-e.
//!
//! O leiaute aceita apenas os formatos `AAAA-MM-DD` (`TSData`) e
//! `AAAA-MM-DDThh:mm:ss±hh:mm` (`TSDateTimeUTC`), com ano entre 2000 e 2099 e
//! deslocamento de fuso em horas inteiras, até 12:00. Não há dependência de
//! crate de calendário: a validação é local e determinística.

use crate::nfse::erro::ErroNfse;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Atraso de segurança aplicado ao relógio fiscal, em segundos.
pub const ATRASO_RELOGIO_FISCAL_SEGUNDOS: u64 = 60;
/// Deslocamento fixo de Brasília em relação ao UTC, em segundos.
pub const DESLOCAMENTO_BRASILIA_SEGUNDOS: i64 = -3 * 60 * 60;

/// Data no formato `AAAA-MM-DD` usada em `dCompet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataFiscal {
    ano: u16,
    mes: u8,
    dia: u8,
}

impl DataFiscal {
    /// Valida ano, mês e dia.
    pub fn new(ano: u16, mes: u8, dia: u8) -> Result<Self, ErroNfse> {
        if !(2000..=2099).contains(&ano) {
            return Err(ErroNfse::campo("data", "ano fora de 2000..=2099"));
        }
        if !(1..=12).contains(&mes) {
            return Err(ErroNfse::campo("data", "mês fora de 1..=12"));
        }
        let limite = dias_no_mes(ano, mes);
        if dia == 0 || dia > limite {
            return Err(ErroNfse::campo(
                "data",
                format!("dia {dia} inválido para {ano:04}-{mes:02}"),
            ));
        }
        Ok(Self { ano, mes, dia })
    }

    /// Lê `AAAA-MM-DD`.
    pub fn parse(entrada: &str) -> Result<Self, ErroNfse> {
        let bytes = entrada.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(ErroNfse::campo(
                "data",
                format!("formato esperado AAAA-MM-DD: {entrada:?}"),
            ));
        }
        let ano = decimal(&entrada[0..4])?;
        let mes = decimal(&entrada[5..7])?;
        let dia = decimal(&entrada[8..10])?;
        Self::new(
            u16::try_from(ano).map_err(|_| ErroNfse::campo("data", "ano inválido"))?,
            u8::try_from(mes).map_err(|_| ErroNfse::campo("data", "mês inválido"))?,
            u8::try_from(dia).map_err(|_| ErroNfse::campo("data", "dia inválido"))?,
        )
    }

    /// Ano.
    pub fn ano(&self) -> u16 {
        self.ano
    }

    /// Mês.
    pub fn mes(&self) -> u8 {
        self.mes
    }

    /// Dia.
    pub fn dia(&self) -> u8 {
        self.dia
    }
}

impl fmt::Display for DataFiscal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.ano, self.mes, self.dia)
    }
}

/// Data e hora com fuso, no formato `AAAA-MM-DDThh:mm:ss±hh:mm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataHoraFiscal {
    data: DataFiscal,
    hora: u8,
    minuto: u8,
    segundo: u8,
    /// Sinal do deslocamento: `-` ou `+`.
    sinal: char,
    /// Horas do deslocamento (0 a 12).
    deslocamento: u8,
}

impl DataHoraFiscal {
    /// Valida os componentes.
    pub fn new(
        data: DataFiscal,
        hora: u8,
        minuto: u8,
        segundo: u8,
        sinal: char,
        deslocamento: u8,
    ) -> Result<Self, ErroNfse> {
        if hora > 23 {
            return Err(ErroNfse::campo("dhEmi", "hora fora de 0..=23"));
        }
        if minuto > 59 {
            return Err(ErroNfse::campo("dhEmi", "minuto fora de 0..=59"));
        }
        if segundo > 59 {
            return Err(ErroNfse::campo("dhEmi", "segundo fora de 0..=59"));
        }
        if !matches!(sinal, '+' | '-') {
            return Err(ErroNfse::campo("dhEmi", "sinal de fuso deve ser + ou -"));
        }
        if deslocamento > 12 {
            return Err(ErroNfse::campo(
                "dhEmi",
                "deslocamento de fuso acima de 12:00",
            ));
        }
        if sinal == '-' && deslocamento == 12 {
            return Err(ErroNfse::campo(
                "dhEmi",
                "o leiaute só aceita -12:00 como +12:00",
            ));
        }
        Ok(Self {
            data,
            hora,
            minuto,
            segundo,
            sinal,
            deslocamento,
        })
    }

    /// Lê `AAAA-MM-DDThh:mm:ss±hh:mm`.
    pub fn parse(entrada: &str) -> Result<Self, ErroNfse> {
        let bytes = entrada.as_bytes();
        if bytes.len() != 25
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes[22] != b':'
            || !matches!(bytes[19], b'+' | b'-')
        {
            return Err(ErroNfse::campo(
                "dhEmi",
                format!("formato esperado AAAA-MM-DDThh:mm:ss±hh:mm: {entrada:?}"),
            ));
        }
        let data = DataFiscal::parse(&entrada[0..10])?;
        let hora = u8::try_from(decimal(&entrada[11..13])?)
            .map_err(|_| ErroNfse::campo("dhEmi", "hora inválida"))?;
        let minuto = u8::try_from(decimal(&entrada[14..16])?)
            .map_err(|_| ErroNfse::campo("dhEmi", "minuto inválido"))?;
        let segundo = u8::try_from(decimal(&entrada[17..19])?)
            .map_err(|_| ErroNfse::campo("dhEmi", "segundo inválido"))?;
        let deslocamento = u8::try_from(decimal(&entrada[20..22])?)
            .map_err(|_| ErroNfse::campo("dhEmi", "deslocamento inválido"))?;
        if &entrada[23..25] != "00" {
            return Err(ErroNfse::campo(
                "dhEmi",
                "o leiaute aceita apenas fuso com minutos zerados",
            ));
        }
        Self::new(
            data,
            hora,
            minuto,
            segundo,
            char::from(bytes[19]),
            deslocamento,
        )
    }

    /// Data.
    pub fn data(&self) -> DataFiscal {
        self.data
    }

    /// Relógio fiscal seguro: instante atual menos 60 segundos em `-03:00`.
    pub fn agora() -> Result<Self, ErroNfse> {
        Self::fiscal_em(SystemTime::now())
    }

    /// Relógio fiscal seguro para um instante injetado: menos 60 segundos em
    /// `-03:00`, com viradas de dia, mês, ano e bissexto calculadas em
    /// aritmética sobre `SystemTime`.
    pub fn fiscal_em(instante: SystemTime) -> Result<Self, ErroNfse> {
        let segundos = segundos_desde_epoca(instante)?;
        let atrasado = segundos
            .checked_sub(ATRASO_RELOGIO_FISCAL_SEGUNDOS)
            .ok_or_else(|| ErroNfse::campo("relogio", "instante anterior ao atraso fiscal"))?;
        let local = i64::try_from(atrasado)
            .ok()
            .and_then(|valor| valor.checked_add(DESLOCAMENTO_BRASILIA_SEGUNDOS))
            .and_then(|valor| u64::try_from(valor).ok())
            .ok_or_else(|| ErroNfse::campo("relogio", "instante fora do intervalo fiscal"))?;
        Self::de_segundos(local, '-', 3)
    }

    /// Converte um instante do sistema para o fuso de Brasília sem atraso.
    pub fn de_instante(instante: SystemTime) -> Result<Self, ErroNfse> {
        let segundos = segundos_desde_epoca(instante)?;
        let local = i64::try_from(segundos)
            .ok()
            .and_then(|valor| valor.checked_add(DESLOCAMENTO_BRASILIA_SEGUNDOS))
            .and_then(|valor| u64::try_from(valor).ok())
            .ok_or_else(|| ErroNfse::campo("relogio", "instante fora do intervalo fiscal"))?;
        Self::de_segundos(local, '-', 3)
    }

    /// Formata um instante em UTC no padrão `AAAA-MM-DDThh:mm:ss+00:00`.
    pub fn formatar_utc(instante: SystemTime) -> Result<String, ErroNfse> {
        let segundos = segundos_desde_epoca(instante)?;
        let (ano, mes, dia, hora, minuto, segundo) = componentes_de_segundos(segundos)?;
        Ok(format!(
            "{ano:04}-{mes:02}-{dia:02}T{hora:02}:{minuto:02}:{segundo:02}+00:00"
        ))
    }

    fn de_segundos(segundos: u64, sinal: char, deslocamento: u8) -> Result<Self, ErroNfse> {
        let (ano, mes, dia, hora, minuto, segundo) = componentes_de_segundos(segundos)?;
        let ano = u16::try_from(ano)
            .map_err(|_| ErroNfse::campo("relogio", "ano fora do intervalo fiscal"))?;
        let data = DataFiscal::new(ano, mes, dia)?;
        Self::new(data, hora, minuto, segundo, sinal, deslocamento)
    }

    fn segundos_utc(&self) -> i64 {
        let dias = dias_desde_epoca(self.data.ano, self.data.mes, self.data.dia);
        let local = dias * 86_400
            + i64::from(self.hora) * 3_600
            + i64::from(self.minuto) * 60
            + i64::from(self.segundo);
        let fuso = i64::from(self.deslocamento) * 3_600;
        if self.sinal == '-' {
            local + fuso
        } else {
            local - fuso
        }
    }
}

impl Ord for DataHoraFiscal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.segundos_utc()
            .cmp(&other.segundos_utc())
            .then_with(|| (self.sinal, self.deslocamento).cmp(&(other.sinal, other.deslocamento)))
    }
}

impl PartialOrd for DataHoraFiscal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for DataHoraFiscal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}T{:02}:{:02}:{:02}{}{:02}:00",
            self.data, self.hora, self.minuto, self.segundo, self.sinal, self.deslocamento
        )
    }
}

fn segundos_desde_epoca(instante: SystemTime) -> Result<u64, ErroNfse> {
    instante
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_secs())
        .map_err(|_| ErroNfse::campo("relogio", "instante anterior a 1970-01-01"))
}

fn componentes_de_segundos(segundos: u64) -> Result<(i64, u8, u8, u8, u8, u8), ErroNfse> {
    let dias = i64::try_from(segundos / 86_400)
        .map_err(|_| ErroNfse::campo("relogio", "data fora do intervalo"))?;
    let resto = segundos % 86_400;
    let (ano, mes, dia) = data_de_dias(dias);
    let hora =
        u8::try_from(resto / 3_600).map_err(|_| ErroNfse::campo("relogio", "hora inválida"))?;
    let minuto = u8::try_from((resto % 3_600) / 60)
        .map_err(|_| ErroNfse::campo("relogio", "minuto inválido"))?;
    let segundo =
        u8::try_from(resto % 60).map_err(|_| ErroNfse::campo("relogio", "segundo inválido"))?;
    Ok((ano, mes, dia, hora, minuto, segundo))
}

fn data_de_dias(dias: i64) -> (i64, u8, u8) {
    let z = dias + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let ano = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dia = doy - (153 * mp + 2) / 5 + 1;
    let mes = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = if mes <= 2 { ano + 1 } else { ano };
    (
        ano,
        u8::try_from(mes).unwrap_or_default(),
        u8::try_from(dia).unwrap_or_default(),
    )
}

fn dias_desde_epoca(ano: u16, mes: u8, dia: u8) -> i64 {
    let y = i64::from(ano) - i64::from(mes <= 2);
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if mes > 2 {
        i64::from(mes) - 3
    } else {
        i64::from(mes) + 9
    };
    let doy = (153 * mp + 2) / 5 + i64::from(dia) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn decimal(entrada: &str) -> Result<u32, ErroNfse> {
    if entrada.is_empty() || !entrada.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroNfse::campo(
            "data",
            format!("valor não numérico: {entrada:?}"),
        ));
    }
    entrada
        .parse()
        .map_err(|_| ErroNfse::campo("data", format!("valor fora do intervalo: {entrada:?}")))
}

fn dias_no_mes(ano: u16, mes: u8) -> u8 {
    match mes {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if bissexto(ano) => 29,
        2 => 28,
        _ => 0,
    }
}

fn bissexto(ano: u16) -> bool {
    (ano.is_multiple_of(4) && !ano.is_multiple_of(100)) || ano.is_multiple_of(400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aceita_data_e_hora_do_leiaute() {
        assert_eq!(
            DataFiscal::parse("2026-11-08").expect("data").to_string(),
            "2026-11-08"
        );
        let dh = DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("data e hora");
        assert_eq!(dh.to_string(), "2026-11-08T10:00:00-03:00");
    }

    #[test]
    fn valida_bissexto_e_limites() {
        assert!(DataFiscal::new(2024, 2, 29).is_ok());
        assert!(DataFiscal::new(2025, 2, 29).is_err());
        assert!(DataFiscal::new(1999, 1, 1).is_err());
        assert!(DataFiscal::new(2026, 13, 1).is_err());
        assert!(DataFiscal::new(2026, 4, 31).is_err());
    }

    #[test]
    fn recusa_formato_fora_do_leiaute() {
        assert!(DataHoraFiscal::parse("2026-11-08T10:00:00.000-03:00").is_err());
        assert!(DataHoraFiscal::parse("2026-11-08T10:00:00-03:30").is_err());
        assert!(DataHoraFiscal::parse("2026-11-08T24:00:00-03:00").is_err());
        assert!(DataHoraFiscal::parse("2026-11-08 10:00:00-03:00").is_err());
    }

    #[test]
    fn relogio_fiscal_aplica_atraso_e_fuso() {
        let instante = UNIX_EPOCH + std::time::Duration::from_secs(1_794_142_800);
        let fiscal = DataHoraFiscal::fiscal_em(instante).expect("dhEmi");
        assert_eq!(fiscal.to_string(), "2026-11-08T09:59:00-03:00");
    }

    #[test]
    fn relogio_fiscal_vira_dia_mes_ano_e_bissexto() {
        let bissexto = UNIX_EPOCH + std::time::Duration::from_secs(1_709_261_970);
        assert_eq!(
            DataHoraFiscal::fiscal_em(bissexto)
                .expect("bissexto")
                .to_string(),
            "2024-02-29T23:58:30-03:00"
        );
        let ano = UNIX_EPOCH + std::time::Duration::from_secs(1_735_698_600);
        assert_eq!(
            DataHoraFiscal::fiscal_em(ano).expect("ano").to_string(),
            "2024-12-31T23:29:00-03:00"
        );
        let mes = UNIX_EPOCH + std::time::Duration::from_secs(1_772_332_200);
        assert_eq!(
            DataHoraFiscal::fiscal_em(mes).expect("mes").to_string(),
            "2026-02-28T23:29:00-03:00"
        );
    }

    #[test]
    fn relogio_fiscal_cruza_meia_noite_e_recusa_instante_curto() {
        let marco = UNIX_EPOCH + std::time::Duration::from_secs(1_772_334_030);
        assert_eq!(
            DataHoraFiscal::fiscal_em(marco)
                .expect("virada de mes")
                .to_string(),
            "2026-02-28T23:59:30-03:00"
        );
        let ano = UNIX_EPOCH + std::time::Duration::from_secs(1_767_236_415);
        assert_eq!(
            DataHoraFiscal::fiscal_em(ano)
                .expect("virada de ano")
                .to_string(),
            "2025-12-31T23:59:15-03:00"
        );
        let curto = UNIX_EPOCH + std::time::Duration::from_secs(30);
        assert!(DataHoraFiscal::fiscal_em(curto).is_err());
    }

    #[test]
    fn ordenacao_considera_fuso_horario_em_utc() {
        let brasilia = DataHoraFiscal::parse("2026-11-08T10:15:30-03:00").expect("brt");
        let utc_antes = DataHoraFiscal::parse("2026-11-08T11:15:30+00:00").expect("utc");
        assert!(utc_antes < brasilia);

        let utc_igual = DataHoraFiscal::parse("2026-11-08T13:15:30+00:00").expect("utc igual");
        let leste_igual = DataHoraFiscal::parse("2026-11-08T15:15:30+02:00").expect("leste igual");
        assert_eq!(brasilia.segundos_utc(), 1_794_143_730);
        assert_eq!(utc_igual.segundos_utc(), 1_794_143_730);
        assert_eq!(leste_igual.segundos_utc(), 1_794_143_730);
        assert_ne!(brasilia.cmp(&utc_igual), std::cmp::Ordering::Equal);
        assert_eq!(brasilia.cmp(&brasilia), std::cmp::Ordering::Equal);

        let fevereiro = DataHoraFiscal::parse("2024-02-29T23:00:00-03:00").expect("bissexto");
        let marco = DataHoraFiscal::parse("2024-03-01T01:00:00+00:00").expect("marco");
        assert!(marco < fevereiro);

        assert_eq!(dias_desde_epoca(2000, 1, 1), 10_957);
        assert_eq!(dias_desde_epoca(2000, 1, 15), 10_971);
        assert_eq!(dias_desde_epoca(2000, 2, 29), 11_016);
        assert_eq!(dias_desde_epoca(2024, 2, 29), 19_782);
        assert_eq!(dias_desde_epoca(2024, 3, 1), 19_783);
        assert_eq!(dias_desde_epoca(2026, 3, 15), 20_527);
        assert_eq!(dias_desde_epoca(2026, 11, 8), 20_765);
        assert_eq!(dias_desde_epoca(2099, 12, 31), 47_481);
        assert_eq!(
            dias_desde_epoca(2025, 1, 1) - dias_desde_epoca(2024, 12, 31),
            1
        );

        for segundos in [946_695_600u64, 1_709_210_096, 1_794_143_730, 4_102_430_400] {
            let dh = DataHoraFiscal::de_segundos(segundos, '+', 0).expect("roundtrip");
            assert_eq!(dh.segundos_utc(), segundos as i64);
        }
    }
}
