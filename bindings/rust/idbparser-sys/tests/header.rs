//! Checks src/lib.rs against include/idbparser.h: constants, struct fields and function signatures.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Default, Debug)]
struct Api {
    constants: BTreeMap<String, i64>,
    structs: BTreeMap<String, Vec<(String, String)>>,
    functions: BTreeMap<String, Vec<(String, String)>>,
}

fn strip_comments(text: &str) -> String {
    let mut output = String::new();
    let mut rest = text;
    loop {
        let block = rest.find("/*");
        let line = rest.find("//");
        match (block, line) {
            (Some(b), l) if l.map_or(true, |l| b < l) => {
                output.push_str(&rest[..b]);
                let end = rest[b..].find("*/").expect("unterminated comment") + b + 2;
                output.push(' ');
                rest = &rest[end..];
            }
            (_, Some(l)) => {
                output.push_str(&rest[..l]);
                rest = rest[l..].find('\n').map_or("", |n| &rest[l + n..]);
            }
            _ => {
                output.push_str(rest);
                return output;
            }
        }
    }
}

fn parse_integer(text: &str) -> i64 {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text),
    };
    let value = match digits.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16),
        None => digits.parse(),
    }
    .unwrap_or_else(|_| panic!("bad integer {text}"));
    if negative {
        -value
    } else {
        value
    }
}

fn rust_name(name: &str) -> String {
    match name {
        "type" => "type_".into(),
        _ => name.into(),
    }
}

/// Translates a C type such as `const char *const *` into the Rust spelling without spaces.
fn rust_type(c_type: &str) -> String {
    let spaced = c_type.replace('*', " * ");
    let mut tokens: Vec<&str> = spaced.split_whitespace().collect();
    let mut pointee_const = false;
    if tokens.first() == Some(&"const") {
        pointee_const = true;
        tokens.remove(0);
    }
    let base = match tokens[0] {
        "int8_t" => "i8",
        "uint8_t" => "u8",
        "int16_t" => "i16",
        "uint16_t" => "u16",
        "int32_t" => "i32",
        "uint32_t" => "u32",
        "int64_t" => "i64",
        "uint64_t" => "u64",
        "size_t" => "usize",
        "char" => "c_char",
        "void" if tokens.len() == 1 => "()",
        "void" => "c_void",
        other => other,
    };
    let mut result = base.to_string();
    let mut index = 1;
    while index < tokens.len() {
        assert_eq!(tokens[index], "*", "unexpected token in {c_type}");
        result = format!("*{}{}", if pointee_const { "const" } else { "mut" }, result);
        index += 1;
        pointee_const = tokens.get(index) == Some(&"const");
        if pointee_const {
            index += 1;
        }
    }
    result
}

/// Splits `type name` at the last identifier.
fn split_declaration(declaration: &str) -> (String, String) {
    let declaration = declaration.trim();
    let split = declaration.rfind(|c: char| !(c.is_alphanumeric() || c == '_')).expect("no type") + 1;
    (rust_name(&declaration[split..]), rust_type(&declaration[..split]))
}

fn parse_header(path: &Path) -> Api {
    let text = fs::read_to_string(path).unwrap();
    let begin = text.find("/* cdef begin */").unwrap();
    let end = text.find("/* cdef end */").unwrap();
    let text = strip_comments(&text[begin..end]);
    let mut api = Api::default();
    let mut code = String::new();
    for line in text.lines() {
        if let Some(define) = line.trim().strip_prefix("#define ") {
            let (name, value) = define.trim().split_once(char::is_whitespace).unwrap();
            api.constants.insert(name.into(), parse_integer(value));
        } else {
            code.push_str(line);
            code.push(' ');
        }
    }
    let mut rest = code.as_str();
    let mut statements = Vec::new();
    while let Some(start) = rest.find(|c: char| !c.is_whitespace()) {
        rest = &rest[start..];
        let semicolon = rest.find(';').unwrap();
        let brace = rest.find('{');
        if rest.starts_with("typedef struct") && brace.map_or(false, |b| b < semicolon) {
            let brace = brace.unwrap();
            let close = rest.find('}').unwrap();
            let after = &rest[close + 1..];
            let semicolon = after.find(';').unwrap();
            let name = after[..semicolon].trim().to_string();
            let fields = rest[brace + 1..close].split(';').filter(|f| !f.trim().is_empty()).map(split_declaration).collect();
            api.structs.insert(name, fields);
            rest = &after[semicolon + 1..];
        } else {
            statements.push(rest[..semicolon].trim().to_string());
            rest = &rest[semicolon + 1..];
        }
    }
    for statement in statements {
        if statement.starts_with("typedef") {
            continue;
        }
        let open = statement.find('(').unwrap();
        let close = statement.rfind(')').unwrap();
        let (name, return_type) = split_declaration(&statement[..open]);
        let mut parameters = vec![("return".to_string(), return_type)];
        let list = statement[open + 1..close].trim();
        if list != "void" {
            parameters.extend(list.split(',').map(split_declaration));
        }
        api.functions.insert(name, parameters);
    }
    api
}

fn parse_bindings(path: &Path) -> Api {
    let text = strip_comments(&fs::read_to_string(path).unwrap());
    let mut api = Api::default();
    let mut current_struct: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if let Some(constant) = line.strip_prefix("pub const ") {
            let (name, rest) = constant.split_once(':').unwrap();
            let value = rest.split_once('=').unwrap().1.trim_end_matches(';');
            api.constants.insert(name.trim().into(), parse_integer(value));
        } else if let Some(name) = line.strip_prefix("pub struct ") {
            let name = name.trim_end_matches('{').trim().to_string();
            api.structs.insert(name.clone(), Vec::new());
            current_struct = Some(name);
        } else if line == "}" {
            current_struct = None;
        } else if let (Some(name), Some(field)) = (&current_struct, line.strip_prefix("pub ")) {
            let (field, field_type) = field.trim_end_matches(',').split_once(':').unwrap();
            api.structs.get_mut(name).unwrap().push((field.trim().into(), field_type.replace(' ', "")));
        }
    }
    api.structs.retain(|_, fields| !fields.is_empty());
    let extern_block = &text[text.find("extern \"C\" {").unwrap()..];
    for statement in extern_block.split(';').filter_map(|s| s.split_once("pub fn ").map(|(_, f)| f)) {
        let open = statement.find('(').unwrap();
        let close = statement.rfind(')').unwrap();
        let return_type = statement[close + 1..].trim().strip_prefix("->").map_or("()".to_string(), |r| r.replace(' ', ""));
        let mut parameters = vec![("return".to_string(), return_type)];
        let list = statement[open + 1..close].trim();
        if !list.is_empty() {
            for parameter in list.split(',') {
                let (name, parameter_type) = parameter.split_once(':').unwrap();
                parameters.push((name.trim().into(), parameter_type.replace(char::is_whitespace, "")));
            }
        }
        api.functions.insert(statement[..open].trim().into(), parameters);
    }
    api
}

#[test]
fn bindings_match_header() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = parse_header(&root.join("../../../include/idbparser.h"));
    let bindings = parse_bindings(&root.join("src/lib.rs"));
    assert!(header.functions.len() > 90, "parsed {} functions", header.functions.len());
    assert_eq!(header.constants, bindings.constants);
    assert_eq!(header.structs, bindings.structs);
    assert_eq!(header.functions.keys().collect::<Vec<_>>(), bindings.functions.keys().collect::<Vec<_>>());
    for (name, parameters) in &header.functions {
        assert_eq!(parameters, &bindings.functions[name], "{name}");
    }
}

#[test]
fn library_links() {
    let version = unsafe { std::ffi::CStr::from_ptr(idbparser_sys::idb_version()) };
    assert!(!version.to_bytes().is_empty());
}
