# Rebuilds Tailwind CSS from index.html and inlines it into the page.
# Usage: npx tailwindcss@3.4.17 -c tailwind.config.js -i tailwind.in.css -o tailwind.css --minify && python3 build-css.py
import re
css = open('tailwind.css', encoding='utf-8').read().strip()
p = 'index.html'; s = open(p, encoding='utf-8').read()
block = '<!-- TW:START -->\n    <style id="tw">' + css + '</style>\n    <!-- TW:END -->'
if '<!-- TW:START -->' in s:
    s = re.sub(r'<!-- TW:START -->.*?<!-- TW:END -->', lambda m: block, s, flags=re.S)
else:
    a = '    <link rel="stylesheet" href="tailwind.css?v=1">'
    assert s.count(a) == 1
    s = s.replace(a, '    ' + block)
open(p, 'w', encoding='utf-8').write(s)
print('inlined', len(css), 'bytes')
