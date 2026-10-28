import re

with open('frontend/app.js', 'r', encoding='utf-8') as f:
    text = f.read()

# Eliminar lineas de separadores que son puros caracteres basura (=== o ---)
# Solo los comentarios de separacion como // ===...=== o // ---...---
text = re.sub(r'// [=\-]{10,}\n', '// ---\n', text)

# Arreglar "SISTEMA EN L?NEA" y variantes
text = re.sub(r'SISTEMA EN L[^\'"]*NEA', 'EN LINEA', text)
text = re.sub(r'SISTEMA EN L[^\'"]*', 'EN LINEA', text)

# Arreglar "Util para" con char corrupto
text = re.sub(r'[^\x00-\x7F]til para', 'Util para', text)

# Limpiar cualquier caracter que no sea ASCII o espanol basico
# pero SIN tocar los strings de HTML/JS que tienen tildes correctas
# Solo limpiar en comentarios de codigo
def fix_comment_line(m):
    line = m.group(0)
    # Si la linea es solo un comentario de separacion, simplificar
    if re.match(r'^//\s*[^a-zA-Z]*$', line.strip()):
        return '// ---'
    return line

# Reemplazar caracteres de reemplazo unicode que quedan
text = text.replace('\ufffd', '')
# Limpiar el patron especifico de los separadores
text = re.sub(r'//\s*\?[\?\s]+\n', '// ---\n', text)

with open('frontend/app.js', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

print('app.js fixed')

# Hacer lo mismo para index.html
with open('frontend/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

text = text.replace('\ufffd', '')
text = re.sub(r'SISTEMA EN L[^<"\']*', 'EN LINEA', text)

with open('frontend/index.html', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

print('index.html fixed')
