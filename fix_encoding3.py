import os
import re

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
        with open(file, 'rb') as f:
            content_bytes = f.read()
            
        content_str = content_bytes.decode('utf-8')
        
        # Replace double carriage returns \r\r\n with \r\n, or \n\n with \n if it was double spaced
        content_str = content_str.replace('\r\r\n', '\r\n')
        # Some empty lines might have been doubled
        content_str = re.sub(r'\n\s*\n\s*\n', '\n\n', content_str)
        
        # Also clean up the remaining garbage characters
        for k, v in replacements.items():
            content_str = content_str.replace(k, v)
            
        with open(file, 'wb') as f:
            f.write(content_str.encode('utf-8'))
        print(f"Fixed {file}")
    except Exception as e:
        print(f"Error {file}: {e}")
