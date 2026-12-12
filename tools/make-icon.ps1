# Генератор иконки Rust Browser: рисует оранжевый скруглённый квадрат с «R»,
# собирает многоразмерный app.ico (PNG-записи) и icon_64.rgba для окна tao.
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "..\assets")
)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$out = [System.IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $out | Out-Null

function Add-RoundedRect([System.Drawing.Drawing2D.GraphicsPath]$p, [double]$x, [double]$y, [double]$w, [double]$h, [double]$r) {
    $d = $r * 2
    $p.AddArc([single]$x, [single]$y, [single]$d, [single]$d, 180, 90)
    $p.AddArc([single]($x + $w - $d), [single]$y, [single]$d, [single]$d, 270, 90)
    $p.AddArc([single]($x + $w - $d), [single]($y + $h - $d), [single]$d, [single]$d, 0, 90)
    $p.AddArc([single]$x, [single]($y + $h - $d), [single]$d, [single]$d, 90, 90)
    $p.CloseFigure()
}

function New-IconBitmap([int]$s) {
    $bmp = New-Object System.Drawing.Bitmap($s, $s, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    Add-RoundedRect $path 0 0 $s $s ($s * 0.22)

    $c1 = [System.Drawing.Color]::FromArgb(255, 255, 140, 80)
    $c2 = [System.Drawing.Color]::FromArgb(255, 226, 66, 26)
    $rect = New-Object System.Drawing.Rectangle(0, 0, $s, $s)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $c1, $c2, 45.0)
    $g.FillPath($brush, $path)

    # тонкое кольцо-орбита — браузерный намёк (только на крупных размерах,
    # чтобы не шуметь в 16–24 px)
    if ($s -ge 32) {
        $ringW = [Math]::Max(1.0, $s * 0.018)
        $ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(80, 255, 255, 255), [single]$ringW)
        $ringD = $s * 0.66
        $g.DrawEllipse($ringPen, [single](($s - $ringD) / 2), [single](($s - $ringD) / 2), [single]$ringD, [single]$ringD)
        $ringPen.Dispose()
    }

    # белая «R»
    $fontSize = [Math]::Round($s * 0.58)
    if ($fontSize -lt 8) { $fontSize = 8 }
    try {
        $font = New-Object System.Drawing.Font("Segoe UI Black", [single]$fontSize, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
    } catch {
        $font = New-Object System.Drawing.Font("Segoe UI", [single]$fontSize, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    }
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = [System.Drawing.StringAlignment]::Center
    $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
    $textRect = New-Object System.Drawing.RectangleF(0, 0, [single]$s, [single]$s)
    $g.DrawString("R", $font, [System.Drawing.Brushes]::White, $textRect, $fmt)

    $font.Dispose(); $fmt.Dispose(); $brush.Dispose(); $path.Dispose(); $g.Dispose()
    return $bmp
}

$sizes = @(16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
$pngs = New-Object System.Collections.ArrayList

foreach ($s in $sizes) {
    $bmp = New-IconBitmap $s
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    [void]$pngs.Add($ms.ToArray())
    $bmp.Dispose(); $ms.Dispose()
}

# Превью для чата/документации
$p256 = New-IconBitmap 256
$p256.Save((Join-Path $out "icon.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$p256.Dispose()
$p512 = New-IconBitmap 512
$p512.Save((Join-Path $out "icon_512.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$p512.Dispose()

# app.ico (PNG-записи поддерживаются Windows Vista+)
$icoPath = Join-Path $out "app.ico"
$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $data = $pngs[$i]
    $dim = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length)
    $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($data in $pngs) { $bw.Write($data) }
$bw.Flush(); $bw.Dispose(); $fs.Dispose()

# icon_64.rgba — BGRA -> RGBA для tao::Icon::from_rgba
$bmp = New-IconBitmap 64
$bmp.Save((Join-Path $out "icon_64.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$r64 = New-Object System.Drawing.Rectangle(0, 0, 64, 64)
$bits = $bmp.LockBits($r64, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$n = 64 * 64 * 4
$buf = New-Object byte[] $n
[System.Runtime.InteropServices.Marshal]::Copy($bits.Scan0, $buf, 0, $n)
$bmp.UnlockBits($bits); $bmp.Dispose()

$rgba = New-Object byte[] $n
for ($i = 0; $i -lt $n; $i += 4) {
    $rgba[$i]     = $buf[$i + 2]
    $rgba[$i + 1] = $buf[$i + 1]
    $rgba[$i + 2] = $buf[$i]
    $rgba[$i + 3] = $buf[$i + 3]
}
[System.IO.File]::WriteAllBytes((Join-Path $out "icon_64.rgba"), $rgba)

"OK: $icoPath, icon.png, icon_512.png, icon_64.rgba"
