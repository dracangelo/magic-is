"""
Magic number database for file type identification.
Each entry: (offset, magic_bytes, extension(s), description)
"""

MAGIC_DB = [
    # ── Executables & Code ──────────────────────────────────────────────
    (0, b'\x4D\x5A',                       ['exe', 'dll', 'com', 'sys', 'scr', 'drv'], "Windows PE Executable"),
    (0, b'\x7F\x45\x4C\x46',               ['elf', 'so', 'axf'],                        "ELF Executable (Linux/Unix)"),
    (0, b'\xCE\xFA\xED\xFE',               ['macho'],                                   "Mach-O Executable (macOS 32-bit)"),
    (0, b'\xCF\xFA\xED\xFE',               ['macho'],                                   "Mach-O Executable (macOS 64-bit)"),
    (0, b'\xCA\xFE\xBA\xBE',               ['macho', 'class'],                          "Mach-O Fat Binary / Java Class"),
    (0, b'\x23\x21',                       ['sh', 'py', 'rb', 'pl'],                    "Script (Shebang)"),

    # ── Archives ────────────────────────────────────────────────────────
    (0, b'\x50\x4B\x03\x04',               ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk', 'ipa'], "ZIP Archive (or ZIP-based format)"),
    (0, b'\x50\x4B\x05\x06',               ['zip'],                                     "ZIP Archive (empty)"),
    (0, b'\x52\x61\x72\x21\x1A\x07',       ['rar'],                                     "RAR Archive"),
    (0, b'\x1F\x8B',                       ['gz', 'tgz'],                               "Gzip Compressed"),
    (0, b'\x42\x5A\x68',                   ['bz2'],                                     "Bzip2 Compressed"),
    (0, b'\xFD\x37\x7A\x58\x5A\x00',       ['xz'],                                     "XZ Compressed"),
    (0, b'\x37\x7A\xBC\xAF\x27\x1C',       ['7z'],                                     "7-Zip Archive"),
    (0, b'\x1F\x9D',                       ['z', 'tar.z'],                              "Compress'd Archive"),
    (0, b'\x75\x73\x74\x61\x72',           ['tar'],                                     "TAR Archive"),
    (0, b'\x4C\x5A\x49\x50',               ['lz'],                                      "LZ Compressed"),

    # ── Images ──────────────────────────────────────────────────────────
    (0, b'\xFF\xD8\xFF',                   ['jpg', 'jpeg'],                             "JPEG Image"),
    (0, b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A', ['png'],                                 "PNG Image"),
    (0, b'\x47\x49\x46\x38\x37\x61',       ['gif'],                                    "GIF87a Image"),
    (0, b'\x47\x49\x46\x38\x39\x61',       ['gif'],                                    "GIF89a Image"),
    (0, b'\x42\x4D',                       ['bmp'],                                     "BMP Image"),
    (0, b'\x49\x49\x2A\x00',               ['tif', 'tiff'],                            "TIFF Image (little-endian)"),
    (0, b'\x4D\x4D\x00\x2A',               ['tif', 'tiff'],                            "TIFF Image (big-endian)"),
    (0, b'\x00\x00\x01\x00',               ['ico'],                                     "Windows Icon"),
    (0, b'\x52\x49\x46\x46',               ['webp', 'wav', 'avi'],                     "RIFF Container (WebP/WAV/AVI)"),
    (0, b'\x38\x42\x50\x53',               ['psd'],                                     "Adobe Photoshop"),
    (0, b'\x00\x00\x00\x0C\x6A\x50\x20\x20', ['jp2'],                                 "JPEG 2000"),

    # ── Video ────────────────────────────────────────────────────────────
    (0, b'\x00\x00\x00\x18\x66\x74\x79\x70', ['mp4', 'm4v'],                          "MP4 Video"),
    (0, b'\x00\x00\x00\x20\x66\x74\x79\x70', ['mp4'],                                 "MP4 Video"),
    (4, b'\x66\x74\x79\x70\x4D\x53\x4E\x56', ['mp4'],                                 "MP4 Video (MSNV)"),
    (4, b'\x66\x74\x79\x70\x69\x73\x6F\x6D', ['mp4'],                                 "MP4 Video (isom)"),
    (0, b'\x1A\x45\xDF\xA3',               ['mkv', 'webm'],                            "Matroska / WebM Video"),
    (0, b'\x00\x00\x01\xBA',               ['mpg', 'mpeg', 'vob'],                     "MPEG Video"),
    (0, b'\x00\x00\x01\xB3',               ['mpg', 'mpeg'],                            "MPEG Video Stream"),
    (0, b'\x46\x4C\x56\x01',               ['flv'],                                     "Flash Video"),
    (0, b'\x30\x26\xB2\x75\x8E\x66\xCF\x11', ['wmv', 'wma', 'asf'],                  "Windows Media"),

    # ── Audio ────────────────────────────────────────────────────────────
    (0, b'\x49\x44\x33',                   ['mp3'],                                     "MP3 Audio (ID3 tag)"),
    (0, b'\xFF\xFB',                       ['mp3'],                                     "MP3 Audio"),
    (0, b'\xFF\xF3',                       ['mp3'],                                     "MP3 Audio"),
    (0, b'\x66\x4C\x61\x43',               ['flac'],                                    "FLAC Audio"),
    (0, b'\x4F\x67\x67\x53',               ['ogg', 'oga', 'ogv'],                      "OGG Container"),
    (0, b'\x4D\x34\x41\x20',               ['m4a'],                                     "M4A Audio"),

    # ── Documents ────────────────────────────────────────────────────────
    (0, b'\x25\x50\x44\x46',               ['pdf'],                                     "PDF Document"),
    (0, b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1', ['doc', 'xls', 'ppt', 'msg'],           "Microsoft Office (legacy OLE)"),
    (0, b'\x3C\x3F\x78\x6D\x6C',           ['xml', 'svg', 'xhtml'],                   "XML Document"),
    (0, b'\x3C\x21\x44\x4F\x43\x54\x59\x50\x45', ['html', 'htm'],                    "HTML Document"),
    (0, b'\x3C\x68\x74\x6D\x6C',           ['html', 'htm'],                            "HTML Document"),
    (0, b'\xEF\xBB\xBF',                   ['txt', 'xml', 'html'],                     "UTF-8 BOM Text"),
    (0, b'\xFF\xFE',                       ['txt', 'xml'],                              "UTF-16 LE Text"),
    (0, b'\xFE\xFF',                       ['txt', 'xml'],                              "UTF-16 BE Text"),
    (0, b'\x7B\x5C\x72\x74\x66',           ['rtf'],                                     "Rich Text Format"),

    # ── Disk Images ──────────────────────────────────────────────────────
    (0, b'\x4B\x44\x4D',                   ['vmdk'],                                    "VMware Disk Image"),
    (0, b'\x51\x46\x49\xFB',               ['qcow2'],                                   "QEMU QCOW2 Disk Image"),
    (0, b'\x63\x6F\x6E\x65\x63\x74\x69\x78', ['vhd', 'vhdx'],                        "VHD/VHDX Disk Image"),
    (0x1FE, b'\x55\xAA',                   ['img', 'iso'],                              "MBR Boot Sector"),

    # ── Certificates & Keys ──────────────────────────────────────────────
    (0, b'\x30\x82',                       ['der', 'cer', 'crt'],                      "DER Certificate"),
    (0, b'\x2D\x2D\x2D\x2D\x2D\x42\x45\x47\x49\x4E', ['pem', 'key', 'crt'],         "PEM Encoded Data"),

    # ── Databases ────────────────────────────────────────────────────────
    (0, b'\x53\x51\x4C\x69\x74\x65\x20\x66\x6F\x72\x6D\x61\x74\x20\x33\x00', ['db', 'sqlite', 'sqlite3'], "SQLite Database"),
    (0, b'\x4D\x59\x49\x53\x41\x4D',       ['MYI'],                                    "MySQL Index File"),

    # ── Fonts ────────────────────────────────────────────────────────────
    (0, b'\x00\x01\x00\x00\x00',           ['ttf'],                                     "TrueType Font"),
    (0, b'\x4F\x54\x54\x4F',               ['otf'],                                     "OpenType Font"),
    (0, b'\x77\x4F\x46\x46',               ['woff'],                                    "Web Open Font Format"),

    # ── Misc ─────────────────────────────────────────────────────────────
    (0, b'\x50\x41\x52\x31',               ['parquet'],                                 "Apache Parquet"),
    (0, b'\x4F\x62\x6A\x01',               ['avro'],                                    "Apache Avro"),
    (0, b'\x23\x20',                       ['md', 'txt'],                               "Markdown / Text (# heading)"),
]

# Max bytes to read from a file header
MAX_READ = 520  # enough for MBR check at offset 0x1FE
