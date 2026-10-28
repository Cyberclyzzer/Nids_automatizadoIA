with open('frontend/app.js', 'r', encoding='utf-8') as f:
    text = f.read()

# Fix sniffer status display
import re

# Replace the kpi-sniffer innerHTML assignments - use simple text
text = re.sub(
    r"snifferEl\.innerHTML\s*=\s*'<span class=\"text-green\">.*?</span>';",
    "snifferEl.innerHTML = '<span class=\"text-green\">Activo</span>';",
    text
)
text = re.sub(
    r"snifferEl\.innerHTML\s*=\s*'<span class=\"text-muted\">.*?</span>';",
    "snifferEl.innerHTML = '<span class=\"text-muted\">Inactivo</span>';",
    text
)

# Fix button innerHTML - remove any symbol before 'Activo'
text = re.sub(r"btn\.innerHTML\s*=\s*'[^']*Activo';", "btn.innerHTML = 'Activo';", text)

# Fix SISTEMA EN LINEA
text = re.sub(r"text\.textContent\s*=\s*'[^']*EN LINEA[^']*';", "text.textContent = 'EN LINEA';", text)

with open('frontend/app.js', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print('Fixed')
