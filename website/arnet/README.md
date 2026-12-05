# ar-net.info — strona marketingowa (osobny produkt)

Statyczna strona firmowa **Ar-Net / **: oferta utrzymania IT, pakiety, cennik, kontakt.

To **nie** jest Control Panel i **nie** jest częścią stacku panelu na `192.168.2.9`.

| | Marketing (`ar-net.info`) | Control Panel |
|---|---|---|
| Produkt | Strona firmowa / leady | Panel operatorski + agenci |
| Hosting | Osobny serwer / document root domeny | Docker compose panelu |
| Stack | HTML/CSS/JS statyczne | Go API + SPA + agent Windows |

## Zawartość
- `index.html`, `style.css`, `app.js`, `favicon.svg`
- `robots.txt`, `sitemap.xml`
- `.htaccess` (Apache: HTTPS + nagłówki)

## Wdrożenie (osobny serwer)
1. Wgraj **zawartość** tego katalogu do document root `ar-net.info` (bez zbędnego podfolderu).
2. HTTPS (Let’s Encrypt).
3. Sprawdź `https://ar-net.info/` i `mailto:biuro@ar-net.info`.
4. Przy nginx: redirect HTTP→HTTPS i te same security headers w server block (bez `.htaccess`).

Kopia robocza na Desktop (`Bip/strona/arnet`) może zostać jako staging przed wgraniem na hosting marketingowy — synchronizuj z tym katalogiem.

## Uwagi
- Ceny netto, wycena indywidualna.
- Sekcja Control Panel na stronie tylko **opisuje** produkt operatorski; nie linkuje do instalacji panelu jako „tej samej strony”.
- Poświadczenie bezpieczeństwa: ogólna informacja; poziom/klauzula dopiero w umowie/NDA.
