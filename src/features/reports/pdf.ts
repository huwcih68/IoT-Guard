import { jsPDF } from 'jspdf'
import fontUrl from '@/assets/BeVietnamPro-Regular.ttf?url'
import { token } from '@/lib/token'
export async function renderPDF(title: string, lines: string[], rows: object[], bars: [string, number][]) {
  const font = await fetch(fontUrl)
  if (!font.ok) throw Error('Could not read the local Unicode font')
  const buf = new Uint8Array(await font.arrayBuffer())
  let bin = ''
  for (let i = 0; i < buf.length; i += 8192) bin += String.fromCharCode(...buf.subarray(i, i + 8192))
  const doc = new jsPDF({ unit: 'mm', format: 'a4', compress: true, putOnlyUsedFonts: true })
  doc.addFileToVFS('BeVietnamPro.ttf', btoa(bin))
  doc.addFont('BeVietnamPro.ttf', 'BeVietnamPro', 'normal')
  doc.setFont('BeVietnamPro')
  let y = 0,
    page = 0
  function header() {
    if (page) doc.addPage()
    page++
    y = 15
    doc.setTextColor(token('pdf-ink'))
    doc.setFontSize(10)
    doc.text('IoTGuard     /     ' + page, 17, y)
    y += 12
  }
  function write(text: string, size = 10) {
    doc.setFontSize(size)
    for (const line of doc.splitTextToSize(
      Array.from(text, (c) => (c.charCodeAt(0) < 32 ? ' ' : c)).join(''),
      175,
    )) {
      if (y > 276) {
        header()
        doc.setFontSize(size)
      }
      doc.text(String(line), 17, y)
      y += size * 0.52
    }
  }
  header()
  write(title, 17)
  y += 3
  lines.forEach((line) => write(line))
  y += 5
  for (const [label, n] of bars.slice(0, 6)) {
    if (y > 264) header()
    write(label + '    ' + n)
    doc.setFillColor(token('pdf-line'))
    doc.rect(17, y - 2, Math.max(1, (n / Math.max(1, bars[0][1])) * 160), 2, 'F')
    y += 5
  }
  for (const [i, row] of rows.entries()) {
    y += 4
    if (y > 258) header()
    write('#' + (i + 1), 12)
    Object.entries(row).forEach(([k, v]) =>
      write(k + '   ' + (v == null ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v))),
    )
  }
  return doc.output('datauristring').split(',')[1]
}
