import os
import sys

def fix_mojibake(filepath):
    try:
        with open(filepath, 'rb') as f:
            raw_bytes = f.read()
        
        # Decode as utf-8 (which it currently is, containing the corrupted glyphs)
        text = raw_bytes.decode('utf-8')
        
        # The text actually contains characters that were utf-8 bytes interpreted as cp1252/latin1
        # Encode as latin1 to get the original utf-8 bytes back, then decode as utf-8
        try:
            fixed_text = text.encode('latin1').decode('utf-8')
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(fixed_text)
            print(f"Fixed {filepath}")
        except UnicodeEncodeError:
            # Maybe it's a mix, or my previous powershell replace command messed up the roundtrip for lines 217, 219, 362
            # Let's fallback to manual replacement for known patterns if encode fails
            print(f"Encode failed for {filepath}, replacing known mojibake manually")
            
            replacements = {
                'â€”': '—',
                'Ã³': 'ó',
                'Ã­': 'í',
                'Â¿': '¿',
                'Ã±': 'ñ',
                'Ã¡': 'á',
                'â†’': '→',
                'â— ': '● ',
                'â—‹': '○',
                'â• ': '═',
                'â”€': '─',
                'Â·': '·',
                'âš ': '⚠',
                'Ã©': 'é'
            }
            
            for k, v in replacements.items():
                text = text.replace(k, v)
                
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(text)
            print(f"Manually fixed known mojibake in {filepath}")
            
    except Exception as e:
        print(f"Error processing {filepath}: {e}")

fix_mojibake('frontend/app.js')
fix_mojibake('frontend/index.html')
