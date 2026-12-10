# Inspect the icon Windows actually extracts from each release executable.
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Executables)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
foreach ($file in $Executables) {
    $path = (Resolve-Path -LiteralPath $file).Path
    $icon = [System.Drawing.Icon]::ExtractAssociatedIcon($path)
    if (!$icon) { throw "Missing application icon in $file" }
    try {
        $image = $icon.ToBitmap()
        try {
            # Sample the original blue disc, white dot and transparent margin.
            $disc = $image.GetPixel([int]($image.Width * .145), [int]($image.Height / 2))
            $center = $image.GetPixel([int]($image.Width / 2), [int]($image.Height / 2))
            if ($disc.A -lt 240 -or [Math]::Abs($disc.R - 47) -gt 8 -or
                [Math]::Abs($disc.G - 128) -gt 8 -or [Math]::Abs($disc.B - 216) -gt 8 -or
                $center.R -lt 245 -or $center.G -lt 245 -or $center.B -lt 245 -or
                $image.GetPixel(0, 0).A -gt 8) {
                throw "The shell returned a different icon for $file"
            }
        } finally { $image.Dispose() }
    } finally { $icon.Dispose() }
}
