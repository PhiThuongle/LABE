/******************************************************************************
*  xlsx.h - minimal single-sheet .xlsx writer (no external dependencies)
*
*  Writes a real Office Open XML workbook as a stored (uncompressed) ZIP.
*  Text cells use inline strings, so Vietnamese (UTF-8, with diacritics) is
*  preserved and Excel opens it directly. Numbers are written as numeric cells.
******************************************************************************/
#ifndef MINI_XLSX_H
#define MINI_XLSX_H

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace xlsx {

struct Cell {
    bool number;
    std::string text;   // text value, or the numeric string for numbers
    static Cell str(const std::string& s) { return { false, s }; }
    static Cell num(double v) { char b[64]; std::snprintf(b, sizeof(b), "%.4f", v); return { true, b }; }
    static Cell inum(long long v) { return { true, std::to_string(v) }; }
};
using Row = std::vector<Cell>;

/* ---- CRC32 (needed by ZIP even for stored entries) ---- */
inline uint32_t crc32(const std::string& s)
{
    static uint32_t tbl[256];
    static bool init = false;
    if(!init) {
        for(uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for(int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tbl[i] = c;
        }
        init = true;
    }
    uint32_t c = 0xFFFFFFFFu;
    for(unsigned char ch : s) c = tbl[(c ^ ch) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

inline std::string xml_escape(const std::string& s)
{
    std::string o;
    for(char c : s) {
        switch(c) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            default: o += c;
        }
    }
    return o;
}

inline std::string col_ref(int col)   // 0 -> A, 25 -> Z, 26 -> AA
{
    std::string s;
    ++col;
    while(col > 0) { int r = (col - 1) % 26; s = char('A' + r) + s; col = (col - 1) / 26; }
    return s;
}

/* ---- ZIP (stored) helpers ---- */
inline void put16(std::string& b, uint16_t v) { b += char(v & 0xFF); b += char((v >> 8) & 0xFF); }
inline void put32(std::string& b, uint32_t v) { for(int i = 0; i < 4; ++i) b += char((v >> (8 * i)) & 0xFF); }

struct Entry { std::string name, data; uint32_t crc; uint32_t off; };

inline void add_entry(std::string& zip, std::vector<Entry>& dir, const std::string& name, const std::string& data)
{
    Entry e; e.name = name; e.data = data; e.crc = crc32(data); e.off = (uint32_t)zip.size();
    // local file header
    put32(zip, 0x04034b50); put16(zip, 20); put16(zip, 0); put16(zip, 0);
    put16(zip, 0); put16(zip, 0x21);                       // time, date (dummy)
    put32(zip, e.crc); put32(zip, (uint32_t)data.size()); put32(zip, (uint32_t)data.size());
    put16(zip, (uint16_t)name.size()); put16(zip, 0);
    zip += name; zip += data;
    dir.push_back(e);
}

/* Build the sheet XML from rows */
inline std::string sheet_xml(const std::vector<Row>& rows)
{
    std::string s = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>";
    for(size_t r = 0; r < rows.size(); ++r) {
        s += "<row r=\"" + std::to_string(r + 1) + "\">";
        for(size_t c = 0; c < rows[r].size(); ++c) {
            const Cell& cell = rows[r][c];
            std::string ref = col_ref((int)c) + std::to_string(r + 1);
            if(cell.number)
                s += "<c r=\"" + ref + "\"><v>" + cell.text + "</v></c>";
            else
                s += "<c r=\"" + ref + "\" t=\"inlineStr\"><is><t xml:space=\"preserve\">"
                   + xml_escape(cell.text) + "</t></is></c>";
        }
        s += "</row>";
    }
    s += "</sheetData></worksheet>";
    return s;
}

/* Write workbook with a single sheet named `sheet` */
inline bool write(const std::string& path, const std::string& sheet, const std::vector<Row>& rows)
{
    std::string zip;
    std::vector<Entry> dir;

    add_entry(zip, dir, "[Content_Types].xml",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
        "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
        "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
        "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>"
        "<Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        "</Types>");

    add_entry(zip, dir, "_rels/.rels",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>"
        "</Relationships>");

    add_entry(zip, dir, "xl/workbook.xml",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" "
        "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">"
        "<sheets><sheet name=\"" + xml_escape(sheet) + "\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>");

    add_entry(zip, dir, "xl/_rels/workbook.xml.rels",
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
        "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>"
        "</Relationships>");

    add_entry(zip, dir, "xl/worksheets/sheet1.xml", sheet_xml(rows));

    // central directory
    uint32_t cd_off = (uint32_t)zip.size();
    for(const Entry& e : dir) {
        put32(zip, 0x02014b50); put16(zip, 20); put16(zip, 20); put16(zip, 0); put16(zip, 0);
        put16(zip, 0); put16(zip, 0x21);
        put32(zip, e.crc); put32(zip, (uint32_t)e.data.size()); put32(zip, (uint32_t)e.data.size());
        put16(zip, (uint16_t)e.name.size()); put16(zip, 0); put16(zip, 0);
        put16(zip, 0); put16(zip, 0); put32(zip, 0); put32(zip, e.off);
        zip += e.name;
    }
    uint32_t cd_size = (uint32_t)zip.size() - cd_off;
    put32(zip, 0x06054b50); put16(zip, 0); put16(zip, 0);
    put16(zip, (uint16_t)dir.size()); put16(zip, (uint16_t)dir.size());
    put32(zip, cd_size); put32(zip, cd_off); put16(zip, 0);

    FILE* f = std::fopen(path.c_str(), "wb");
    if(!f) return false;
    std::fwrite(zip.data(), 1, zip.size(), f);
    std::fclose(f);
    return true;
}

} // namespace xlsx
#endif
