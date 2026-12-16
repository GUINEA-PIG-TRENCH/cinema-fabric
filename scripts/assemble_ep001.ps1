<#
.SYNOPSIS
Assembles EP001_master.mp4 from ep001_video.mp4, ep001_voiceover.wav, and burned-in ep001_captions.srt, then verifies via ffprobe.
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$RawDir = Join-Path $Root "episodes\EP001\assets\raw"
$RenderDir = Join-Path $Root "episodes\EP001\renders"
New-Item -ItemType Directory -Path $RenderDir -Force | Out-Null

$VideoIn = Join-Path $RawDir "ep001_video.mp4"
$AudioIn = Join-Path $RawDir "ep001_voiceover.wav"
$SrtRel = "episodes/EP001/narration/ep001_captions.srt"
$SrtAbs = Join-Path $Root "episodes\EP001\narration\ep001_captions.srt"
$MasterOut = Join-Path $RenderDir "EP001_master.mp4"

if (-not (Test-Path -LiteralPath $VideoIn)) { throw "Missing video input: $VideoIn" }
if (-not (Test-Path -LiteralPath $AudioIn)) { throw "Missing audio input: $AudioIn" }
if (-not (Test-Path -LiteralPath $SrtAbs)) { throw "Missing captions SRT: $SrtAbs" }

Push-Location $Root
try {
    Write-Host "Muxing + burning captions ($SrtRel) into EP001_master.mp4..."
    $vf = "subtitles='$SrtRel':force_style='FontName=Consolas,FontSize=18,PrimaryColour=&H00F7EDE6,BackColour=&H80140E0B,BorderStyle=3,Outline=1,MarginV=28'"
    & ffmpeg -y -loglevel error -i $VideoIn -i $AudioIn -vf $vf -c:v libx264 -preset ultrafast -crf 20 -pix_fmt yuv420p -threads 2 -c:a aac -b:a 192k -ar 48000 -movflags +faststart -shortest $MasterOut
    if ($LASTEXITCODE -ne 0) { throw "ffmpeg mux/burn-in failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "Assembled: $MasterOut ($([math]::Round((Get-Item $MasterOut).Length / 1MB, 2)) MiB)"
& ffprobe -v error -show_entries format=duration,size -show_entries stream=codec_type,codec_name,width,height,r_frame_rate,sample_rate,channels -of json $MasterOut
if ($LASTEXITCODE -ne 0) { throw "ffprobe failed with exit code $LASTEXITCODE" }
