//! `ufw-waf` and attacks in disguise: escaped, compressed, encoded twice, or
//! behind so much padding that nobody looks any more.

#[path = "waf_parts/mod.rs"]
mod parts;

use std::time::{Duration, Instant};

use parts::*;

const JSON: &str = "application/json";

/// `{"note": …, "q": "1' or 1=1--"}`, written by Node's zlib.
const GZIP: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 109, 198, 49, 10, 128, 48, 16, 4, 192, 175, 44, 215, 216,
    36, 69, 90, 193, 199, 4, 57, 146, 128, 201, 105, 110, 11, 65, 252, 187, 31, 112, 170, 121, 100,
    24, 85, 86, 201, 56, 108, 20, 157, 160, 222, 12, 112, 3, 107, 38, 88, 117, 42, 154, 195, 173,
    43, 107, 27, 5, 52, 236, 214, 207, 169, 238, 225, 103, 18, 228, 146, 85, 210, 2, 155, 72, 91,
    138, 81, 222, 15, 68, 86, 190, 159, 102, 0, 0, 0,
];
/// The same kind of text in two gzip members; Node reads both as one.
const TWO_MEMBERS: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 0, 3, 171, 86, 202, 203, 47, 73, 85, 178, 82, 202, 72, 44, 202, 205,
    73, 45, 46, 86, 210, 81, 42, 84, 178, 82, 2, 0, 238, 53, 106, 45, 24, 0, 0, 0, 31, 139, 8, 0,
    0, 0, 0, 0, 0, 3, 51, 84, 87, 200, 47, 82, 48, 180, 53, 212, 213, 85, 170, 5, 0, 34, 219, 27,
    249, 13, 0, 0, 0,
];
const ZLIB: &[u8] = &[
    120, 156, 109, 198, 49, 10, 128, 48, 16, 4, 192, 175, 44, 215, 216, 36, 69, 90, 193, 199, 4,
    57, 146, 128, 201, 105, 110, 11, 65, 252, 187, 31, 112, 170, 121, 100, 24, 85, 86, 201, 56,
    108, 20, 157, 160, 222, 12, 112, 3, 107, 38, 88, 117, 42, 154, 195, 173, 43, 107, 27, 5, 52,
    236, 214, 207, 169, 238, 225, 103, 18, 228, 146, 85, 210, 2, 155, 72, 91, 138, 81, 222, 15, 53,
    176, 34, 79,
];
const RAW_DEFLATE: &[u8] = &[
    109, 198, 49, 10, 128, 48, 16, 4, 192, 175, 44, 215, 216, 36, 69, 90, 193, 199, 4, 57, 146,
    128, 201, 105, 110, 11, 65, 252, 187, 31, 112, 170, 121, 100, 24, 85, 86, 201, 56, 108, 20,
    157, 160, 222, 12, 112, 3, 107, 38, 88, 117, 42, 154, 195, 173, 43, 107, 27, 5, 52, 236, 214,
    207, 169, 238, 225, 103, 18, 228, 146, 85, 210, 2, 155, 72, 91, 138, 81, 222, 15,
];
const BROTLI: &[u8] = &[
    27, 101, 0, 224, 29, 7, 206, 185, 39, 136, 160, 203, 159, 68, 142, 91, 217, 35, 183, 7, 53, 57,
    242, 147, 232, 225, 17, 3, 233, 215, 150, 214, 32, 44, 58, 101, 28, 227, 128, 253, 187, 85,
    231, 149, 7, 26, 54, 224, 60, 209, 121, 26, 122, 204, 228, 38, 122, 172, 65, 174, 175, 43, 151,
    215, 162, 144, 52, 176, 23, 161, 147, 236, 145, 37, 92, 36, 204, 18, 15,
];

fn coded(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// A request with a body of bytes.
fn packed(kind: &str, encoding: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST /api HTTP/1.1\r\nHost: shop.example\r\nContent-Type: {kind}\r\n{encoding}\
         Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn status(waf: &Waf, request: &[u8]) -> u16 {
    let mut c = waf.client();
    c.send(request);
    c.reply().status
}

#[test]
fn a_disguise_does_not_hide_an_attack() {
    let (backend, seen) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    let twice = coded(&coded("1' or 1=1--"));
    let three_times = coded(&twice);
    let json = |b: &str| post("/api", JSON, b).into_bytes();
    let form = |b: &str| post("/f", FORM, b).into_bytes();
    let gz = "Content-Encoding: gzip\r\n";
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("escapes in JSON", json(r#"{"q":"1\u0027 \u006fr 1\u003d1--"}"#)),
        ("escapes in a JSON key", json(r#"{"1\u0027 \u006fr 1=1--":1}"#)),
        ("a script in JSON", json(r#"{"q":"\u003cscr\u0069pt>x"}"#)),
        ("JSON that calls itself text", post("/api", "text/plain", r#"{"q":"1\u0027 \u006fr 1=1--"}"#).into()),
        ("JSON in a form", form(&format!("d={}", coded(r#"{"q":"1\u0027 \u006fr 1=1--"}"#)))),
        ("JSON in an address", get(&format!("/s?d={}", coded(r#"{"q":"1\u0027 \u006fr 1=1--"}"#))).into()),
        ("coded twice, address", get(&format!("/s?q={twice}")).into()),
        ("coded three times, address", get(&format!("/s?q={three_times}")).into()),
        ("coded twice, form", form(&format!("q={twice}"))),
        ("coded twice, JSON", json(&format!(r#"{{"q":"{}"}}"#, coded("1' or 1=1--")))),
        ("gzip", packed(JSON, gz, GZIP)),
        ("x-gzip", packed(JSON, "Content-Encoding: X-GZIP\r\n", GZIP)),
        ("gzip in two members", packed(JSON, gz, TWO_MEMBERS)),
        ("deflate", packed(JSON, "Content-Encoding: deflate\r\n", ZLIB)),
        ("deflate without a header", packed(JSON, "Content-Encoding: deflate\r\n", RAW_DEFLATE)),
        ("brotli", packed(JSON, "Content-Encoding: br\r\n", BROTLI)),
        ("a command", get("/s?q=;id").into()),
        ("a command, coded", get("/s?q=%3Bid").into()),
        ("a command after a pipe", get("/s?q=|whoami").into()),
        ("a command after an address", get("/ping?host=127.0.0.1%26%26cat%20x").into()),
        ("a command in a form", form("q=%3B+id")),
        ("a command in JSON", json(r#"{"q":"; id"}"#)),
        ("a prototype", json(r#"{"name":"x","__proto__":{"admin":true}}"#)),
        ("a prototype, escaped", json(r#"{"a":{"\u005f_proto__":{"admin":true}}}"#)),
        ("a prototype by its constructor", json(r#"{"constructor": {"prototype": {"admin":true}}}"#)),
        ("a prototype in an address", get("/s?__proto__[admin]=1").into()),
        ("a prototype in a form", form("a%5B__proto__%5D%5Badmin%5D=1")),
        (
            "a field that looks like a file",
            post(
                "/f",
                "multipart/form-data; boundary=B",
                "--B\r\nContent-Disposition: form-data; name=\"filename=x\"\r\nX-Note: filename=x\r\n\r\n\
                 1' or 1=1\r\n--B--\r\n",
            )
            .into(),
        ),
        (
            "a boundary inside a field",
            post(
                "/f",
                "multipart/form-data; boundary=B",
                "--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n\
                 x--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\n\
                 1' or 1=1\r\n--B--\r\n",
            )
            .into(),
        ),
    ];
    let mut passed = Vec::new();
    for (what, request) in &cases {
        if status(&waf, request) != 403 {
            passed.push(*what);
        }
    }
    assert!(passed.is_empty(), "these passed: {passed:#?}");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn ordinary_text_still_passes() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    let texts = [
        "Sean O'Brien",
        "SL < 1.0670 and TP > 1.0720",
        "`SELECT * FROM trades`",
        "Get-Process | Sort-Object CPU -Descending; Get-Service | Where-Object {$_.Status -eq 'Running'}",
        "Get-ChildItem -Path C:\\Users\\u0041dmin | ForEach-Object { $_.Name }; ls",
        "Stop-Service -Name Spooler; Start-Service -Name Spooler && echo done",
        "$x = 1; if ($x -eq 1 -or $x -eq 2) { Write-Host \"one or two\" }",
        "Invoke-WebRequest https://example.com/a%20b?x=1%262 -OutFile a.txt; dir",
        "ping 127.0.0.1; whoami",
        "cats; dogs | birds & fish",
        "a list: id; name; env",
        "| id | name |\n|----|------|\n| 1 | a |",
        "100% sure, 50%25 off",
        "the __proto__ property is old",
        "constructor and prototype",
        "either 1 or 2 = 3\nsecond line\ttab \u{1F600} é",
        "https://a.example/login?next=%2Fhome%3Ftab%3D1%26q%3Da%2520b",
    ];
    for text in texts {
        let json = format!(
            "{{\"text\":{},\"n\":[1,2,{{\"id\":null}}]}}",
            json_string(text, false)
        );
        let escaped = format!("{{\"text\":{}}}", json_string(text, true));
        let multi =
            format!("--B\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n{text}\r\n--B--\r\n");
        for (what, request) in [
            (
                "form",
                post("/admin", FORM, &format!("a=1&text={}&b=2", coded(text))),
            ),
            ("json", post("/admin", JSON, &json)),
            ("json, everything escaped", post("/admin", JSON, &escaped)),
            (
                "multipart",
                post("/admin", "multipart/form-data; boundary=B", &multi),
            ),
            ("search", get(&format!("/search?q={}&page=2", coded(text)))),
        ] {
            let r = waf.once(&request);
            assert_eq!(r.status, 200, "{what}: {text}\n{}", r.text());
        }
    }
    for target in [
        "/a?fields=name;id",
        "/a?x=1;id=5",
        "/a;id=5/b",
        "/a?ids=1|2|3&sort=id|name",
    ] {
        assert_eq!(waf.once(&get(target)).status, 200, "{target}");
    }
}

fn json_string(s: &str, all: bool) -> String {
    let mut out = String::from("\"");
    for u in s.encode_utf16() {
        match char::from_u32(u32::from(u)) {
            Some(c) if !all && c.is_ascii_graphic() && c != '"' && c != '\\' => out.push(c),
            Some(' ') if !all => out.push(' '),
            _ => out.push_str(&format!("\\u{u:04x}")),
        }
    }
    out + "\""
}

#[test]
fn what_lies_beyond_the_limit_can_be_inspected_or_refused() {
    let (backend, seen) = echo();
    let long = |kind: &str, n: usize| {
        let pad = "x".repeat(n);
        match kind {
            JSON => post(
                "/api",
                JSON,
                &format!(r#"{{"pad":"{pad}","q":"1' or 1=1--"}}"#),
            ),
            _ => post("/f", FORM, &format!("pad={pad}&q=1%27+or+1%3D1--")),
        }
    };
    let harmless = post(
        "/api",
        JSON,
        &format!(r#"{{"pad":"{}"}}"#, "x".repeat(200_000)),
    );

    // As before, but no longer without a word.
    let waf = Waf::start(backend, "mode = \"block\"");
    for kind in [JSON, FORM] {
        assert_eq!(waf.once(&long(kind, 100_000)).status, 200);
    }
    assert!(waf.log().contains("longer than"), "{}", waf.log());
    let s = waf.status(|s| s.contains("\"uninspected\":2"));
    assert!(s.contains("\"uninspected\":2"), "{s}");

    // More.
    let waf = Waf::start(backend, "mode = \"block\"\ninspect_form_kilobytes = 1024");
    for kind in [JSON, FORM] {
        assert_eq!(waf.once(&long(kind, 1_000_000)).status, 403, "{kind}");
        assert_eq!(waf.once(&long(kind, 2_000_000)).status, 200, "{kind}");
    }

    // Or nothing of the kind.
    let waf = Waf::start(backend, "mode = \"block\"\nuninspected_forms = \"refuse\"");
    seen.lock().unwrap().clear();
    for kind in [JSON, FORM] {
        assert_eq!(waf.once(&long(kind, 100_000)).status, 413, "{kind}");
    }
    assert_eq!(waf.once(&harmless).status, 413);
    for (what, encoding) in [
        ("unknown", "zstd"),
        ("damaged", "gzip"),
        ("nested", "gzip, br, gzip"),
    ] {
        let r = packed(
            JSON,
            &format!("Content-Encoding: {encoding}\r\n"),
            b"{\"q\":1}",
        );
        assert_eq!(status(&waf, &r), 415, "{what}");
    }
    let wide: Vec<u8> = "{\"q\":1}".bytes().flat_map(|b| [b, 0]).collect();
    assert_eq!(
        status(
            &waf,
            &packed("application/json; charset=utf-16le", "", &wide)
        ),
        415
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "the application heard of it"
    );
    assert_eq!(waf.once(&post("/api", JSON, "{\"q\":1}")).status, 200);

    // Only reporting is only reporting.
    let waf = Waf::start(backend, "uninspected_forms = \"refuse\"");
    assert_eq!(waf.once(&harmless).status, 200);
    assert!(waf.log().contains("would refuse"), "{}", waf.log());
}

/// The boundary ends up across two reads wherever it can.
#[test]
fn a_field_behind_a_large_file_is_still_inspected() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    let upload = |size: usize, after: &str| {
        let mut body =
            b"--Bnd\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"\r\n\
                         Content-Type: image/jpeg\r\n\r\n"
                .to_vec();
        body.extend((0..size).map(|i| (i * 7 + (i >> 9)) as u8));
        body.extend_from_slice(
            format!(
                "\r\n--Bnd\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{after}\r\n--Bnd--\r\n"
            )
            .as_bytes(),
        );
        packed("multipart/form-data; boundary=Bnd", "", &body)
    };
    for size in [65_300, 65_400, 65_440, 65_500, 200_000, 3 << 20] {
        assert_eq!(
            status(&waf, &upload(size, "Team, 9-5 & free")),
            200,
            "{size}"
        );
        assert_eq!(status(&waf, &upload(size, "1' or 1=1--")), 403, "{size}");
    }
    // Nobody has to wait for the whole file to be told.
    assert!(waf.log().contains("in the body"), "{}", waf.log());
}

#[test]
fn a_decompression_bomb_costs_little() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"\nuninspected_forms = \"refuse\"");
    // A fixed-code block: one zero, then copies of 258 bytes in 13 bits each.
    let mut bits = vec![true, true, false]; // the last block, type 1
    bits.extend([0, 0, 1, 1, 0, 0, 0, 0].map(|b| b == 1));
    while bits.len() < 60_000 * 8 {
        bits.extend([1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0].map(|b| b == 1));
    }
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    gzip.extend(
        bits.chunks(8)
            .map(|c| c.iter().rev().fold(0u8, |n, b| n << 1 | u8::from(*b))),
    );
    // 200 MB of zeros, by Node.
    const BROTLI_BOMB: &[u8] = &[
        207, 255, 255, 127, 0, 36, 0, 226, 177, 64, 114, 239, 255, 249, 255, 255, 15, 128, 4, 64,
        28, 22, 128, 238, 253, 63, 255, 255, 255, 1, 144, 0, 136, 195, 2, 208, 189, 255, 231, 255,
        255, 63, 0, 18, 0, 113, 88, 0, 186, 247, 255, 252, 255, 255, 7, 64, 2, 32, 14, 11, 64, 247,
        254, 159, 255, 255, 255, 0, 72, 0, 196, 97, 1, 232, 222, 255, 243, 255, 255, 31, 0, 9, 128,
        56, 44, 0, 221, 251, 127, 254, 255, 255, 3, 32, 1, 16, 135, 5, 160, 123, 255, 207, 255,
        255, 127, 0, 36, 0, 226, 176, 0, 116, 239, 255, 249, 255, 255, 15, 128, 4, 64, 28, 22, 128,
        238, 253, 63, 255, 255, 255, 1, 144, 0, 136, 195, 2, 208, 189, 255, 231, 255, 255, 63, 0,
        18, 0, 113, 88, 0, 186, 247, 255, 249, 255, 255, 7, 64, 2, 32, 14, 11, 64, 247, 254, 15,
    ];
    let t = Instant::now();
    std::thread::scope(|s| {
        for i in 0..50 {
            let (name, bomb) = [("gzip", &gzip[..]), ("br", BROTLI_BOMB)][i % 2];
            let waf = &waf;
            s.spawn(move || {
                let r = packed(JSON, &format!("Content-Encoding: {name}\r\n"), bomb);
                assert_eq!(status(waf, &r), 413, "{name}");
            });
        }
    });
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let pid = waf.child.id();
    let peak = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let kb: u64 = peak
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmHWM:")?
                .trim()
                .strip_suffix(" kB")?
                .parse()
                .ok()
        })
        .unwrap();
    assert!(kb < 100_000, "{kb} kB of memory");
}

/// 300 MB, with everything switched on. Nothing is collected on the way.
#[test]
fn a_300_megabyte_upload_passes_with_all_decoding_on() {
    let waf = Waf::start(
        byte_counter(),
        "mode = \"block\"\ninspect_form_kilobytes = 1024\nuninspected_forms = \"refuse\"",
    );
    let piece = vec![0xa5u8; 1 << 20];
    let head = "--Bnd\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.iso\"\r\n\r\n";
    let tail =
        "\r\n--Bnd\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nmy file\r\n--Bnd--\r\n";
    let size = head.len() + 300 * piece.len() + tail.len();
    let mut c = waf.client();
    c.s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    c.send(
        format!(
            "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=Bnd\r\n\
             Content-Length: {size}\r\n\r\n{head}"
        )
        .as_bytes(),
    );
    for _ in 0..300 {
        c.send(&piece);
    }
    c.send(tail.as_bytes());
    let r = c.reply();
    assert_eq!((r.status, r.text()), (200, size.to_string()));
}

/// The promise is 20 ms. It is about the program that is installed, so without
/// optimisation this only looks for something that grows out of hand.
#[test]
fn a_request_costs_less_than_20_milliseconds() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"\nuninspected_forms = \"refuse\"");
    let limit = Duration::from_millis(if cfg!(debug_assertions) { 400 } else { 20 });
    let row =
        r#"{"id":17,"name":"Sean O'Brien \u00e9","note":"a+b%2520c or 1 = 2; union","x":"\"q\""},"#;
    let json = format!("[{}0]", row.repeat(63_000 / row.len()));
    let form = format!("a={}", "%25255Cu0041+or+%2527%3B".repeat(63_000 / 27));
    let cookie = format!(
        "GET /a?b=1 HTTP/1.1\r\nHost: a\r\nCookie: {}\r\n\r\n",
        "k%3Dv; ".repeat(1_900)
    );
    for (what, request) in [
        ("json", post("/api", JSON, &json)),
        ("form", post("/f", FORM, &form)),
        ("headers", cookie),
    ] {
        let mut took: Vec<Duration> = (0..15)
            .map(|_| {
                let mut c = waf.client();
                let t = Instant::now();
                c.send(request.as_bytes());
                assert_eq!(c.reply().status, 200, "{what}");
                t.elapsed()
            })
            .collect();
        took.sort();
        eprintln!(
            "{what}: {} bytes, median {:?}, worst {:?}",
            request.len(),
            took[7],
            took[14]
        );
        assert!(took[7] < limit, "{what}: {:?}", took[7]);
    }
}
