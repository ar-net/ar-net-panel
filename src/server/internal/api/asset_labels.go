package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
	"rsc.io/qr"
)

func (s *Server) loadAssetLabel(r *http.Request, assetID string) (tag, name, serial, owner, location, category string, meta map[string]any, ok bool) {
	if !reUUID.MatchString(assetID) {
		return
	}
	tid, _ := requestScope(r)
	meta = map[string]any{}
	var metaRaw []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tag, name, COALESCE(serial,''), COALESCE(owner,''), COALESCE(location,''), COALESCE(category,''), COALESCE(meta,'{}'::jsonb)
		FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, assetID, tid).
		Scan(&tag, &name, &serial, &owner, &location, &category, &metaRaw)
	if err != nil {
		return
	}
	_ = json.Unmarshal(metaRaw, &meta)
	if meta == nil {
		meta = map[string]any{}
	}
	ok = true
	return
}

// handleAssetQR returns a real QR PNG (rsc.io/qr) for the asset tag URI.
func (s *Server) handleAssetQR(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	tag, name, _, _, _, _, _, ok := s.loadAssetLabel(r, assetID)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	if tag == "" {
		tag = assetID
	}
	qrData := "arnet://asset/" + assetID + "?tag=" + tag
	code, err := qr.Encode(qrData, qr.M)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `
		INSERT INTO asset_qr_codes (asset_id, qr_data, qr_format, generated_at)
		VALUES ($1::uuid, $2, 'png', now())
		ON CONFLICT (asset_id) DO UPDATE SET qr_data=EXCLUDED.qr_data, qr_format='png', generated_at=now()`,
		assetID, qrData)

	want := strings.ToLower(r.URL.Query().Get("format"))
	if want == "svg" {
		svg := qrMatrixSVG(code, name, tag)
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write([]byte(svg))
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "max-age=3600")
	_ = png.Encode(w, code.Image())
}

func qrMatrixSVG(code *qr.Code, name, tag string) string {
	size := code.Size
	scale := 4
	pad := 12
	w := size*scale + pad*2
	h := w + 36
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, w, h, w, h)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/>`, w, h)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" fill="#000"/>`,
					pad+x*scale, pad+y*scale, scale, scale)
			}
		}
	}
	label := tag
	if name != "" && name != tag {
		label = tag + " — " + name
	}
	if len(label) > 42 {
		label = label[:42]
	}
	fmt.Fprintf(&b, `<text x="%d" y="%d" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#111">%s</text>`,
		w/2, w+22, escapeXML(label))
	b.WriteString(`</svg>`)
	return b.String()
}

// handleAssetBarcode returns a Code128B SVG barcode for the asset tag.
func (s *Server) handleAssetBarcode(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	tag, name, _, _, _, _, _, ok := s.loadAssetLabel(r, assetID)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	if tag == "" {
		tag = assetID[:8]
	}
	svg := code128SVG(tag, name)
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=3600")
	_, _ = w.Write([]byte(svg))
}

func (s *Server) handleAssetProtocolPDF(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	tag, name, serial, owner, location, category, meta, ok := s.loadAssetLabel(r, assetID)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	handed := ""
	if v, ok := meta["handed_over_at"].(string); ok {
		handed = v
	}
	rows := [][]string{
		{"Pole", "Wartość"},
		{"Tag", tag},
		{"Nazwa", name},
		{"S/N", serial},
		{"Właściciel", owner},
		{"Lokalizacja", location},
		{"Kategoria", category},
		{"Asset ID", assetID},
		{"Protokół", "Przekazanie / inwentaryzacja"},
		{"Data", time.Now().Format("2006-01-02 15:04")},
	}
	if handed != "" {
		rows = append(rows, []string{"Przekazano", handed})
	}
	path, err := reports.WriteTempPDF("Protokół inwentaryzacji — "+name, rows)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer func() { _ = os.Remove(path) }()
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="protokol-`+assetID+`.pdf"`)
	http.ServeFile(w, r, path)
}

// Minimal Code128B patterns (subset + startB/stop/checksum).
var code128Patterns = []string{
	"212222", "222122", "222221", "121223", "121322", "131222", "122213", "122312", "132212", "221213",
	"221312", "231212", "112232", "122132", "122231", "113222", "123122", "123221", "223211", "221132",
	"221231", "213212", "223112", "312131", "311222", "321122", "321221", "312212", "322112", "322211",
	"212123", "212321", "232121", "111323", "131123", "131321", "112313", "132113", "132311", "211313",
	"231113", "231311", "112133", "112331", "132131", "113123", "113321", "133121", "313121", "211331",
	"231131", "213113", "213311", "213131", "311123", "311321", "331121", "312113", "312311", "332111",
	"314111", "221411", "431111", "111224", "111422", "121124", "121421", "141122", "141221", "112214",
	"112412", "122114", "122411", "142112", "142211", "241211", "221114", "413111", "241112", "134111",
	"111242", "121142", "121241", "114212", "124112", "124211", "411212", "421112", "421211", "212141",
	"214121", "412121", "111143", "111341", "131141", "114113", "114311", "411113", "411311", "113141",
	"114131", "311141", "411131", "211412", "211214", "211232", "2331112",
}

func code128SVG(data, subtitle string) string {
	const startB, stop = 104, 106
	idxs := []int{startB}
	sum := startB
	for i, r := range data {
		v := int(r)
		if v < 32 || v > 126 {
			v = '?'
		}
		code := v - 32
		idxs = append(idxs, code)
		sum += code * (i + 1)
	}
	idxs = append(idxs, sum%103, stop)

	barH := 60
	modW := 2
	x := 20
	var bars bytes.Buffer
	for _, idx := range idxs {
		if idx < 0 || idx >= len(code128Patterns) {
			continue
		}
		pat := code128Patterns[idx]
		for i, ch := range pat {
			w := int(ch-'0') * modW
			if i%2 == 0 {
				fmt.Fprintf(&bars, `<rect x="%d" y="10" width="%d" height="%d" fill="#000"/>`, x, w, barH)
			}
			x += w
		}
	}
	totalW := x + 20
	label := data
	if subtitle != "" {
		label = data + " — " + subtitle
	}
	if len(label) > 48 {
		label = label[:48]
	}
	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="110" viewBox="0 0 %d 110"><rect width="%d" height="110" fill="#fff"/>%s<text x="%d" y="95" text-anchor="middle" font-family="monospace" font-size="12" fill="#111">%s</text></svg>`,
		totalW, totalW, totalW, bars.String(), totalW/2, escapeXML(label),
	)
}
