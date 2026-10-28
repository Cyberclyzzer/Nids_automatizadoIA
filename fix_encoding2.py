import os

files = ['frontend/app.js', 'frontend/index.html']
replacements = {
    'â• ': '═',
    'â”€': '─',
    'â†”': '↔',
    'â†’': '→',
    'Â°': '°',
    'â— ': '● ',
    'â—‹': '○ ',
    'âš ': '⚠',
    'Ã³': 'ó',
    'Ã±': 'ñ',
    'Â¿': '¿',
    'Ã­': 'í',
    'Ã¡': 'á',
    'Ã©': 'é'
}

for file in files:
    try:
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read()
        
        for k, v in replacements.items():
            content = content.replace(k, v)
            
        with open(file, 'w', encoding='utf-8') as f:
            f.write(content)
        print(f"Fixed {file}")
    except Exception as e:
        print(f"Error {file}: {e}")
