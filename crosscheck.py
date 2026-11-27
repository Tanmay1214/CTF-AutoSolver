import re


def ints_from(path):
    raw = open(path, errors="replace").read()
    # labels N = ... / a = ...
    out = {}
    for m in re.finditer(r"\b([Na])\s*=\s*(\d{20,})", raw):
        out[m.group(1)] = int(m.group(2))
    return out


def longest_hex(path):
    raw = open(path, errors="replace").read()
    runs = re.findall(r"[0-9a-fA-F]{16,}", raw)
    return max(runs, key=len) if runs else None


sh = ints_from("/tmp/m14/smallhours.txt")
N_sh = sh.get("N")
a_sh = sh.get("a")
print("smallhours.txt  N bits:", N_sh.bit_length(), " a bits:", a_sh.bit_length())
print("smallhours.txt  N % 223 =", N_sh % 223)

N_txt = int(longest_hex("/tmp/m14/N.txt"), 16)
a_hex = int(longest_hex("/tmp/m14/a.hex"), 16)
print("N.txt           bits:", N_txt.bit_length(), "  == smallhours N:", N_txt == N_sh)
print("a.hex           bits:", a_hex.bit_length(), "  == smallhours a:", a_hex == a_sh)

# also check N.hex / a.txt if present
for p, label in [("/tmp/m14/N.hex", "N.hex"), ("/tmp/m14/a.txt", "a.txt")]:
    try:
        if p.endswith(".hex"):
            v = int(longest_hex(p), 16)
        else:
            m = re.findall(r"\d{20,}", open(p, errors="replace").read())
            v = int(max(m, key=len)) if m else None
        if v:
            print(f"{label:<15} bits:", v.bit_length(), " matches:", v == (N_sh if label.startswith("N") else a_sh))
    except Exception as e:
        print(label, "unreadable", e)
