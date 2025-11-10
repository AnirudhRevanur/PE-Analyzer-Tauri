// Prevents an additional console window on Windows in release builds
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Serialize, Deserialize)]
struct PEAnalysis {
    is_valid_pe: bool,
    magic: String,
    architecture: String,
    sections: Vec<SectionInfo>,
    imports: Vec<String>,
    exports: Vec<String>,
    entry_point: u32,
    image_base: u64,
    subsystem: String,
    characteristics: Vec<String>,
    dll_characteristics: Vec<String>,
    number_of_sections: usize,
    timestamp: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct SectionInfo {
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    characteristics: Vec<String>,
}

#[tauri::command]
fn analyze_pe_file(file_path: String) -> Result<PEAnalysis, String> {
    // Read the file
    let buffer = fs::read(&file_path).map_err(|e| format!("Failed to read file: {}", e))?;

    // Parse PE file
    let pe = PE::parse(&buffer).map_err(|e| format!("Failed to parse PE file: {}", e))?;

    // Extract magic number
    let magic = if pe.is_64 {
        "PE32+ (64-bit)".to_string()
    } else {
        "PE32 (32-bit)".to_string()
    };

    // Architecture
    let architecture = match pe.header.coff_header.machine {
        0x014c => "x86 (32-bit)".to_string(),
        0x8664 => "x64 (64-bit)".to_string(),
        0x0200 => "Intel Itanium".to_string(),
        0x01c0 => "ARM".to_string(),
        0xaa64 => "ARM64".to_string(),
        _ => format!("Unknown (0x{:04X})", pe.header.coff_header.machine),
    };

    // Extract sections
    let sections: Vec<SectionInfo> = pe
        .sections
        .iter()
        .map(|section| {
            let name = String::from_utf8_lossy(&section.name)
                .trim_end_matches('\0')
                .to_string();
            let characteristics = decode_section_characteristics(section.characteristics);

            SectionInfo {
                name,
                virtual_size: section.virtual_size,
                virtual_address: section.virtual_address,
                size_of_raw_data: section.size_of_raw_data,
                characteristics,
            }
        })
        .collect();

    // Extract imports
    let imports: Vec<String> = pe
        .imports
        .iter()
        .map(|import| import.name.to_string())
        .collect();

    // Extract exports
    let exports: Vec<String> = pe
        .exports
        .iter()
        .map(|export| export.name.unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Entry point
    let entry_point = pe.entry;

    // Image base
    let image_base = pe.image_base;

    // Subsystem
    let subsystem = match pe.header.optional_header {
        Some(opt_header) => decode_subsystem(opt_header.windows_fields.subsystem),
        None => "Unknown".to_string(),
    };

    // Characteristics
    let characteristics = decode_characteristics(pe.header.coff_header.characteristics);

    // DLL Characteristics
    let dll_characteristics = match pe.header.optional_header {
        Some(opt_header) => {
            decode_dll_characteristics(opt_header.windows_fields.dll_characteristics)
        }
        None => vec![],
    };

    Ok(PEAnalysis {
        is_valid_pe: true,
        magic,
        architecture,
        sections,
        imports: imports.into_iter().take(50).collect(), // Limit to first 50
        exports: exports.into_iter().take(50).collect(), // Limit to first 50
        entry_point,
        image_base,
        subsystem,
        characteristics,
        dll_characteristics,
        number_of_sections: pe.sections.len(),
        timestamp: pe.header.coff_header.time_date_stamp,
    })
}

fn decode_subsystem(subsystem: u16) -> String {
    match subsystem {
        1 => "Native".to_string(),
        2 => "Windows GUI".to_string(),
        3 => "Windows CUI (Console)".to_string(),
        5 => "OS/2 CUI".to_string(),
        7 => "POSIX CUI".to_string(),
        9 => "Windows CE GUI".to_string(),
        10 => "EFI Application".to_string(),
        11 => "EFI Boot Service Driver".to_string(),
        12 => "EFI Runtime Driver".to_string(),
        13 => "EFI ROM".to_string(),
        14 => "XBOX".to_string(),
        16 => "Windows Boot Application".to_string(),
        _ => format!("Unknown ({})", subsystem),
    }
}

fn decode_characteristics(characteristics: u16) -> Vec<String> {
    let mut result = Vec::new();

    if characteristics & 0x0001 != 0 {
        result.push("Relocation Info Stripped".to_string());
    }
    if characteristics & 0x0002 != 0 {
        result.push("Executable".to_string());
    }
    if characteristics & 0x0004 != 0 {
        result.push("Line Numbers Stripped".to_string());
    }
    if characteristics & 0x0008 != 0 {
        result.push("Local Symbols Stripped".to_string());
    }
    if characteristics & 0x0010 != 0 {
        result.push("Aggressive Working Set Trim".to_string());
    }
    if characteristics & 0x0020 != 0 {
        result.push("Large Address Aware".to_string());
    }
    if characteristics & 0x0080 != 0 {
        result.push("Bytes Reversed (Little Endian)".to_string());
    }
    if characteristics & 0x0100 != 0 {
        result.push("32-bit Machine".to_string());
    }
    if characteristics & 0x0200 != 0 {
        result.push("Debug Info Stripped".to_string());
    }
    if characteristics & 0x0400 != 0 {
        result.push("Removable Run from Swap".to_string());
    }
    if characteristics & 0x0800 != 0 {
        result.push("Network Run from Swap".to_string());
    }
    if characteristics & 0x1000 != 0 {
        result.push("System File".to_string());
    }
    if characteristics & 0x2000 != 0 {
        result.push("DLL".to_string());
    }
    if characteristics & 0x4000 != 0 {
        result.push("Uniprocessor Only".to_string());
    }
    if characteristics & 0x8000 != 0 {
        result.push("Bytes Reversed (Big Endian)".to_string());
    }

    result
}

fn decode_dll_characteristics(dll_characteristics: u16) -> Vec<String> {
    let mut result = Vec::new();

    if dll_characteristics & 0x0040 != 0 {
        result.push("Dynamic Base (ASLR)".to_string());
    }
    if dll_characteristics & 0x0080 != 0 {
        result.push("Force Integrity".to_string());
    }
    if dll_characteristics & 0x0100 != 0 {
        result.push("NX Compatible (DEP)".to_string());
    }
    if dll_characteristics & 0x0200 != 0 {
        result.push("No Isolation".to_string());
    }
    if dll_characteristics & 0x0400 != 0 {
        result.push("No SEH".to_string());
    }
    if dll_characteristics & 0x0800 != 0 {
        result.push("No Bind".to_string());
    }
    if dll_characteristics & 0x1000 != 0 {
        result.push("AppContainer".to_string());
    }
    if dll_characteristics & 0x2000 != 0 {
        result.push("WDM Driver".to_string());
    }
    if dll_characteristics & 0x4000 != 0 {
        result.push("Control Flow Guard".to_string());
    }
    if dll_characteristics & 0x8000 != 0 {
        result.push("Terminal Server Aware".to_string());
    }

    result
}

fn decode_section_characteristics(characteristics: u32) -> Vec<String> {
    let mut result = Vec::new();

    if characteristics & 0x00000020 != 0 {
        result.push("Code".to_string());
    }
    if characteristics & 0x00000040 != 0 {
        result.push("Initialized Data".to_string());
    }
    if characteristics & 0x00000080 != 0 {
        result.push("Uninitialized Data".to_string());
    }
    if characteristics & 0x04000000 != 0 {
        result.push("Not Cacheable".to_string());
    }
    if characteristics & 0x08000000 != 0 {
        result.push("Not Pageable".to_string());
    }
    if characteristics & 0x10000000 != 0 {
        result.push("Shared".to_string());
    }
    if characteristics & 0x20000000 != 0 {
        result.push("Executable".to_string());
    }
    if characteristics & 0x40000000 != 0 {
        result.push("Readable".to_string());
    }
    if characteristics & 0x80000000 != 0 {
        result.push("Writable".to_string());
    }

    result
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .invoke_handler(tauri::generate_handler![analyze_pe_file])
        .run(tauri::generate_context!())
        .expect("error while running Tauri application");
}
