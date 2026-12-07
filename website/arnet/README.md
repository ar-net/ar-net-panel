# Ar-Net — strona oferty (ar-net.info)

Niezależny katalog marketingowy. **Nie** jest serwowany przez `arnet-server` / Caddy panelu.

## Motyw

Wizualnie zgodny z linią **PDC Chat** ([ai.privacydatacoin.com](https://ai.privacydatacoin.com)):

- tło `#05060d`, akcenty cyan `#3bc7ff` / blue `#1e30f3` / hot `#e21e80`
- fonty **Space Grotesk** + **Inter**
- tło: lattice + „chamber” canvas (`app.js`) + karty `.prompt` ze spotlightem

## Pliki

| Plik | Rola |
|------|------|
| `index.html` | Landing oferty Control Panel + pakiety MSP |
| `moduly.html` | Katalog funkcji (układ jak Axence nVision) |
| `style.css` / `app.js` | Motyw PDC + animacje |
| `favicon.svg` | Ikona |

## Publikacja

Wgrać całą zawartość katalogu na hosting `ar-net.info` (static).  
Opisy funkcji (źródło Markdown): [`docs/FUNKCJE.md`](../../docs/FUNKCJE.md).

## Lokalny podgląd

```bash
cd website/arnet
python3 -m http.server 8765
# http://127.0.0.1:8765/
```
