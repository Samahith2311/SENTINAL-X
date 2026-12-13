def lum(hex_c):
    c = [int(hex_c[i:i+2], 16) / 255.0 for i in (1, 3, 5)]
    s = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * s[0] + 0.7152 * s[1] + 0.0722 * s[2]

def cr(c1, c2):
    l1, l2 = lum(c1), lum(c2)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)

dc_dark = {
    "bg": "#0B0F14", "surface": "#121820", "raised": "#19212B",
    "text": "#E8EDF3", "muted": "#98A5B3", "accent": "#4DB6C4",
    "success": "#3FB27F", "warning": "#E0A93B", "critical": "#F5656A",
    "high": "#F59A4A", "medium": "#E0B343", "low": "#58A6E0", "info": "#8B97A5"
}

dc_light = {
    "bg": "#F4F6F9", "surface": "#FFFFFF", "raised": "#EEF2F6",
    "text": "#141A22", "muted": "#52606F", "accent": "#0A6E7D",
    "success": "#17714B", "warning": "#7A5000", "critical": "#B72A30",
    "high": "#9E4A09", "medium": "#7A5900", "low": "#17639F", "info": "#4F5D6C"
}

redlab = {
    "bg": "#090B11", "surface": "#13151D", "raised": "#1B1118",
    "text": "#F4F6FA", "muted": "#A5A7B0", "warm": "#FFEBB9",
    "neon_text": "#FF4A6B", "coral": "#FF7A5C", "success": "#38C98A",
    "warning": "#FFC24B", "critical": "#FF5C6C"
}

print("=== Defense Center Dark ===")
for name in ["text", "muted", "accent", "success", "warning", "critical", "high", "medium", "low", "info"]:
    c = dc_dark[name]
    r_surf = cr(c, dc_dark["surface"])
    r_rais = cr(c, dc_dark["raised"])
    print(f"  {name:10} {c}: vs surface={r_surf:.2f}:1, vs raised={r_rais:.2f}:1 -> {'PASS' if min(r_surf, r_rais) >= 4.5 else 'FAIL'}")

print("\n=== Defense Center Light ===")
for name in ["text", "muted", "accent", "success", "warning", "critical", "high", "medium", "low", "info"]:
    c = dc_light[name]
    r_surf = cr(c, dc_light["surface"])
    r_rais = cr(c, dc_light["raised"])
    print(f"  {name:10} {c}: vs surface={r_surf:.2f}:1, vs raised={r_rais:.2f}:1 -> {'PASS' if min(r_surf, r_rais) >= 4.5 else 'FAIL'}")

print("\n=== REDLAB ===")
for name in ["text", "muted", "warm", "neon_text", "coral", "success", "warning", "critical"]:
    c = redlab[name]
    r_surf = cr(c, redlab["surface"])
    r_rais = cr(c, redlab["raised"])
    print(f"  {name:10} {c}: vs surface={r_surf:.2f}:1, vs raised={r_rais:.2f}:1 -> {'PASS' if min(r_surf, r_rais) >= 4.5 else 'FAIL'}")
