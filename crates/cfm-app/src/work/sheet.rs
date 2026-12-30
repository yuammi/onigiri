//! Bound input before materializing the first worksheet. Never evaluate formulae.
use calamine::{Reader, Xlsx};
use serde_json::Value;
use std::{
    fs::File,
    io::{Cursor, Read},
    path::Path,
};

const LIMIT: u64 = 8 * 1024 * 1024;
const ROWS: usize = 2001;
const COLS: usize = 96;
const INVALID: &str = "invalid_table";
const LARGE: &str = "table_limit";
type Rows = Vec<Vec<String>>;

pub fn read_sheet(path: Option<String>, paste: String) -> Result<Rows, &'static str> {
    let bytes = if let Some(p) = path {
        let ext = Path::new(&p)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !matches!(ext.as_str(), "csv" | "tsv" | "xlsx" | "json" | "txt") {
            return Err(INVALID);
        }
        let file = File::open(p).map_err(|_| "read_file")?;
        if !file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= LIMIT)
        {
            return Err(LARGE);
        }
        let mut raw = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "read_file")?;
        raw
    } else {
        paste.into_bytes()
    };
    if bytes.len() > LIMIT as usize {
        return Err(LARGE);
    }
    let mut rows = if bytes.starts_with(b"PK\x03\x04") {
        xlsx(&bytes)?
    } else {
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.trim_start_matches('\u{feff}').to_owned(),
            Err(_) => encoding_rs::GBK
                .decode_without_bom_handling_and_without_replacement(&bytes)
                .ok_or(INVALID)?
                .into_owned(),
        };
        if text.trim_start().starts_with(['[', '{']) {
            json(&text)?
        } else {
            let line = text.lines().next().ok_or(INVALID)?;
            let sep = if line.contains('\t') {
                b'\t'
            } else if line.contains(';') && !line.contains(',') {
                b';'
            } else {
                b','
            };
            let mut output = vec![];
            for record in csv::ReaderBuilder::new()
                .delimiter(sep)
                .has_headers(false)
                .flexible(true)
                .from_reader(text.as_bytes())
                .records()
            {
                let record = record.map_err(|_| INVALID)?;
                if record.len() > COLS || output.len() >= ROWS {
                    return Err(LARGE);
                }
                output.push(record.iter().map(|s| s.trim().to_owned()).collect());
            }
            output
        }
    };
    if rows.is_empty() || rows[0].is_empty() {
        return Err(INVALID);
    }
    // Discard known sensitive columns before returning even a preview to the webview.
    let private: Vec<_> = rows[0]
        .iter()
        .enumerate()
        .filter_map(|(i, k)| {
            let k = k.to_lowercase();
            [
                "password",
                "passwd",
                "cookie",
                "secret",
                "token",
                "2fa",
                "totp",
                "authorization",
                "密码",
                "密钥",
                "口令",
            ]
            .iter()
            .any(|term| k.contains(term))
            .then_some(i)
        })
        .collect();
    let mut count = 0;
    for row in &mut rows {
        for &i in &private {
            if let Some(s) = row.get_mut(i) {
                s.clear()
            }
        }
        for s in row {
            count += s.len();
            if s.len() > 16384 || count > LIMIT as usize {
                return Err(LARGE);
            }
        }
    }
    Ok(rows)
}

fn xlsx(bytes: &[u8]) -> Result<Rows, &'static str> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| INVALID)?;
    let mut remaining = 32 * 1024 * 1024u64;
    if zip.len() > 1024 {
        return Err(LARGE);
    }
    for i in 0..zip.len() {
        let item = zip.by_index(i).map_err(|_| INVALID)?;
        remaining = remaining.checked_sub(item.size()).ok_or(LARGE)?;
    }
    let mut book = Xlsx::new(Cursor::new(bytes)).map_err(|_| INVALID)?;
    let name = book.sheet_names().first().cloned().ok_or(INVALID)?;
    let mut reader = book.worksheet_cells_reader(&name).map_err(|_| INVALID)?;
    let mut rows = Rows::new();
    let mut size = 0;
    while let Some(cell) = reader.next_cell().map_err(|_| INVALID)? {
        let (r, c) = cell.get_position();
        let (r, c) = (r as usize, c as usize);
        if r >= ROWS || c >= COLS {
            return Err(LARGE);
        }
        let s = calamine::Data::from(cell.get_value().clone()).to_string();
        size += s.len();
        if size > LIMIT as usize {
            return Err(LARGE);
        }
        if rows.len() <= r {
            rows.resize_with(r + 1, Vec::new)
        }
        if rows[r].len() <= c {
            rows[r].resize(c + 1, String::new())
        }
        rows[r][c] = s.trim().to_owned();
    }
    Ok(rows)
}

fn json(text: &str) -> Result<Rows, &'static str> {
    let data: Value = serde_json::from_str(text).map_err(|_| INVALID)?;
    let list = [
        &data,
        &data["list"],
        &data["profiles"],
        &data["data"],
        &data["data"]["list"],
    ]
    .into_iter()
    .find_map(Value::as_array)
    .ok_or(INVALID)?;
    if list.len() >= ROWS {
        return Err(LARGE);
    }
    let mut keys = Vec::new();
    for row in list {
        for k in row.as_object().ok_or(INVALID)?.keys() {
            if !keys.contains(k) {
                keys.push(k.clone());
                if keys.len() > COLS {
                    return Err(LARGE);
                }
            }
        }
    }
    let mut out = vec![keys.clone()];
    for row in list {
        out.push(
            keys.iter()
                .map(|k| match &row[k] {
                    Value::String(s) => s.trim().to_owned(),
                    Value::Number(n) => n.to_string(),
                    Value::Object(_) | Value::Array(_) => "[complex]".into(),
                    _ => String::new(),
                })
                .collect(),
        )
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sources() {
        let r = read_sheet(None, "名称,备注,password\n测试,\"a,b\",sensitive".into()).unwrap();
        assert_eq!(r[1], ["测试", "a,b", ""]);
        assert_eq!(
            read_sheet(None, r#"{"data":{"list":[{"name":"Studio"}]}}"#.into()).unwrap()[1],
            ["Studio"]
        );
        assert_eq!(
            read_sheet(None, "a\tb\nc\td".into()).unwrap()[1],
            ["c", "d"]
        );
        assert!(read_sheet(None, "row\n".repeat(2002)).is_err());
    }
}
