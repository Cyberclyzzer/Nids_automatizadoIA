
# Script de limpieza total del frontend
# Elimina TODOS los caracteres Unicode/emoji problemáticos

import re

def clean_file(filepath):
    with open(filepath, 'rb') as f:
        raw = f.read()
    
    text = raw.decode('utf-8', errors='replace')
    
    # 1. Reemplazar mojibake comunes
    mojibake = {
        'Ã³': 'ó', 'Ã©': 'é', 'Ã­': 'í', 'Ã¡': 'á', 'Ã±': 'ñ',
        'Ã¼': 'ü', 'Ãº': 'ú', 'Â¿': '¿', 'Â°': '°', 'Â·': '·',
        'â€"': '-', "â€™": "'",
        'LÃ NEA': 'LINEA',
    }
    for bad, good in mojibake.items():
        text = text.replace(bad, good)

    # 2. Eliminar caracteres Unicode de dibujo y emojis por rango
    # Circulos (●, ○, •, etc.)
    text = re.sub(r'[\u2022\u25cf\u25cb\u25c6\u25ce\u2b24\u26aa]', '', text)
    # Flechas (→, ←, ↔, etc.) - reemplazar por texto
    text = re.sub(r'[\u2190\u2191\u2192\u2193\u2194\u21d2]', '->', text)
    # Caracteres de caja de dibujo (═══, ───, etc.)
    text = re.sub(r'[\u2500-\u257f]', '-', text)
    text = re.sub(r'[\u2550-\u256c]', '=', text)
    # Simbolos varios (warning ⚠, etc.)
    text = re.sub(r'[\u2600-\u26ff]', '', text)
    # Dingbats (✓, ✗, etc.)
    text = re.sub(r'[\u2700-\u27bf]', '', text)
    # Emojis modernos
    text = re.sub(r'[\U0001f300-\U0001f9ff]', '', text)
    text = re.sub(r'[\U0001fa00-\U0001fa9f]', '', text)

    # 3. Reemplazos específicos de strings en la UI
    ui_fixes = {
        '● Activo': 'Activo',
        '○ Inactivo': 'Inactivo',
        '○  Inactivo': 'Inactivo',
        '●  Activo': 'Activo',
        'SISTEMA EN LINEA': 'EN LINEA',
        'SISTEMA EN LÍNEA': 'EN LINEA',
        'EN LINEA': 'EN LINEA',
    }
    for bad, good in ui_fixes.items():
        text = text.replace(bad, good)

    # 4. Eliminar carácter de reemplazo unicode
    text = text.replace('\ufffd', '')

    # 5. Normalizar saltos de línea y eliminar exceso de líneas vacías
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    text = re.sub(r'\n{3,}', '\n\n', text)

    with open(filepath, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)

    print(f"Limpiado: {filepath} ({len(text)} chars)")

clean_file('frontend/app.js')
clean_file('frontend/index.html')
print("Listo.")
