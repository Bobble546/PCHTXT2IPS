import glob
import os
import re
import struct
import sys


def strip_inline_comment(line: str) -> str:
    """Strips // or # comments only when outside of double quotes."""
    in_quotes = False
    for i, char in enumerate(line):
        if char == '"' and (i == 0 or line[i - 1] != "\\"):
            in_quotes = not in_quotes
        elif not in_quotes:
            if char == "#":
                return line[:i].strip()
            if char == "/" and i + 1 < len(line) and line[i + 1] == "/":
                return line[:i].strip()
    return line.strip()


def parse_value(val_str: str) -> bytes:
    """Parses either a quoted string literal or a hex byte string."""
    val_str = val_str.strip()
    if val_str.startswith('"') and val_str.endswith('"') and len(val_str) >= 2:
        unescaped = bytes(val_str[1:-1], "utf-8").decode("unicode_escape")
        return unescaped.encode("utf-8")

    # Remove '0x' prefixes and any internal whitespace before converting hex
    clean_hex = re.sub(r"\b0x", "", val_str, flags=re.IGNORECASE)
    clean_hex = re.sub(r"\s+", "", clean_hex)
    return bytes.fromhex(clean_hex)


def convert_pchtxt_to_ips(pchtxt_path: str, output_dir: str = None) -> str:
    nsobid = None
    offset_shift = 0
    enabled = True
    patches = []

    with open(pchtxt_path, "r", encoding="utf-8-sig", errors="ignore") as f:
        for line_num, raw_line in enumerate(f, 1):
            line = strip_inline_comment(raw_line)
            if not line:
                continue

            # Parse @ directives
            if line.startswith("@"):
                if line.startswith("@nsobid-"):
                    nsobid = line[len("@nsobid-"):].strip()
                elif line.startswith("@flag"):
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "offset_shift":
                        offset_shift = int(parts[2], 0)
                elif line == "@enabled":
                    enabled = True
                elif line == "@disabled":
                    enabled = False
                elif line == "@stop":
                    break
                continue

            if not enabled:
                continue

            # Match <hex_offset> <value> (with optional 0x prefix on offset)
            match = re.match(r"^(?:0x)?([0-9a-fA-F]{1,8})\s+(.+)$", line)
            if not match:
                print(f"Skipping unrecognized line {line_num}: {line}")
                continue

            raw_offset = int(match.group(1), 16)
            try:
                data_bytes = parse_value(match.group(2))
            except ValueError as err:
                raise ValueError(f"Invalid hex/string value on line {line_num} ('{line}'): {err}")

            final_offset = raw_offset + offset_shift

            if final_offset < 0 or final_offset > 0xFFFFFFFF:
                raise ValueError(f"Offset out of IPS32 range on line {line_num}: {hex(final_offset)}")

            if len(data_bytes) > 0xFFFF:
                raise ValueError(f"Patch data exceeds 65535-byte IPS limit on line {line_num}")

            patches.append((final_offset, data_bytes))

    if not patches:
        raise ValueError("No enabled patches were found in the .pchtxt file.")

    out_name = f"{nsobid}.ips" if nsobid else f"{os.path.splitext(os.path.basename(pchtxt_path))[0]}.ips"
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        out_path = os.path.join(output_dir, out_name)
    else:
        out_path = os.path.join(os.path.dirname(os.path.abspath(pchtxt_path)), out_name)

    with open(out_path, "wb") as out:
        out.write(b"IPS32")
        for offset, data in patches:
            out.write(struct.pack(">IH", offset, len(data)))
            out.write(data)
        out.write(b"EEOF")

    return out_path


if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))

    if len(sys.argv) >= 2:
        files_to_convert = [sys.argv[1]]
        out_folder = sys.argv[2] if len(sys.argv) > 2 else None
    else:
        files_to_convert = glob.glob(os.path.join(script_dir, "*.pchtxt"))
        out_folder = script_dir

    if not files_to_convert:
        print(f"No .pchtxt files found in: {script_dir}")
        input("Press Enter to exit...")
        sys.exit(1)

    for pchtxt_file in files_to_convert:
        print(f"Converting: {os.path.basename(pchtxt_file)}")
        try:
            result_path = convert_pchtxt_to_ips(pchtxt_file, out_folder)
            print(f"Successfully generated: {result_path}\n")
        except Exception as e:
            print(f"Error: {e}\n")

    # Keep the window open if launched by double-clicking in File Explorer
    if len(sys.argv) < 2:
        input("Press Enter to exit...")
