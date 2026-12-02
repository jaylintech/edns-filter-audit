<#
.SYNOPSIS
    EDR-Quiet DNS Content Filter & EDNS0 Diagnostic Audit for Client Windows PCs.
.DESCRIPTION
    Single-file, human-readable PowerShell audit using pure .NET networking.
    Designed to avoid false-positive security alerts:
      - Zero unsigned executables dropped to disk
      - Zero external child utilities launched
      - Zero process enumeration
      - Zero threat-category test domains queried unless -IncludeCategoryTests is set
      - Zero disk writes unless -OutFile is explicitly provided
#>

[CmdletBinding()]
param(
    [int]$TimeoutMs = 3000,
    [switch]$Json,
    [string]$OutFile = "",
    [switch]$IncludeCategoryTests,
    [switch]$SkipPorts,
    [string]$PortHost = "",
    [int[]]$Ports = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 is enabled for Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

$script:Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

$script:EdeCodeNames = @{
    0  = "Other Error"
    1  = "Unsupported DNSKEY Algorithm"
    2  = "Unsupported DS Digest Type"
    3  = "Stale Answer"
    4  = "Forged Answer"
    5  = "DNSSEC Indeterminate"
    6  = "DNSSEC Bogus"
    7  = "Signature Expired"
    8  = "Signature Not Yet Valid"
    9  = "DNSKEY Missing"
    10 = "RRSIGs Missing"
    11 = "No Zone Key Bit Set"
    12 = "NSEC Missing"
    13 = "Cached Error"
    14 = "Not Ready"
    15 = "Blocked"
    16 = "Censored"
    17 = "Filtered"
    18 = "Prohibited"
    19 = "Stale NXDomain Answer"
    20 = "Not Authoritative"
    21 = "Not Supported"
    22 = "No Reachable Authority"
    23 = "Network Error"
    24 = "Invalid Data"
    25 = "Signature Expired before Valid"
    26 = "Too Early"
    27 = "Unsupported NSEC3 Iterations Value"
    28 = "Unable to conform to policy"
    29 = "Synthesized"
}

function Get-RCodeName {
    param([int]$RCode)
    switch ($RCode) {
        0 { return "NOERROR" }
        1 { return "FORMERR" }
        2 { return "SERVFAIL" }
        3 { return "NXDOMAIN" }
        4 { return "NOTIMP" }
        5 { return "REFUSED" }
        default { return "RCODE($RCode)" }
    }
}

function Get-RandomBytes {
    param([int]$Count)
    $buf = New-Object byte[] $Count
    $script:Rng.GetBytes($buf)
    return ,$buf
}

function Encode-DnsName {
    param([string]$Name)
    $clean = $Name.Trim(".")
    $ms = New-Object System.IO.MemoryStream
    if ([string]::IsNullOrEmpty($clean)) {
        $ms.WriteByte(0)
        return ,($ms.ToArray())
    }
    foreach ($label in $clean.Split(".")) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        if ($bytes.Length -eq 0 -or $bytes.Length -gt 63) {
            throw "Invalid DNS label length: $label"
        }
        $ms.WriteByte([byte]$bytes.Length)
        $ms.Write($bytes, 0, $bytes.Length)
    }
    $ms.WriteByte(0)
    return ,($ms.ToArray())
}

function Decode-DnsName {
    param(
        [byte[]]$Data,
        [int]$Offset
    )
    $labels = New-Object System.Collections.Generic.List[string]
    $cur = $Offset
    $nextOffset = -1
    $jumps = 0
    $maxJumps = 32

    while ($true) {
        if ($cur -ge $Data.Length) {
            throw "Truncated DNS name"
        }
        $len = [int]$Data[$cur]
        if ($len -eq 0) {
            if ($nextOffset -eq -1) { $nextOffset = $cur + 1 }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if ($cur + 1 -ge $Data.Length) { throw "Truncated DNS pointer" }
            $ptr = (($len -band 0x3F) -shl 8) -bor [int]$Data[$cur + 1]
            if ($ptr -ge $Data.Length) { throw "Out-of-bounds DNS pointer" }
            if ($nextOffset -eq -1) { $nextOffset = $cur + 2 }
            $cur = $ptr
            $jumps++
            if ($jumps -gt $maxJumps) { throw "DNS pointer loop" }
            continue
        }
        if (($len -band 0xC0) -ne 0) {
            throw "Invalid DNS label prefix"
        }
        $cur++
        if ($cur + $len -gt $Data.Length) { throw "Truncated DNS label" }
        $labels.Add([System.Text.Encoding]::ASCII.GetString($Data, $cur, $len))
        $cur += $len
    }

    $nameOut = if ($labels.Count -eq 0) { "." } else { [string]::Join(".", $labels) }
    return [PSCustomObject]@{
        Name       = $nameOut
        NextOffset = $nextOffset
    }
}

function Write-UInt16BE {
    param([System.IO.Stream]$Stream, [int]$Value)
    $Stream.WriteByte([byte](($Value -shr 8) -band 0xFF))
    $Stream.WriteByte([byte]($Value -band 0xFF))
}

function Write-UInt32BE {
    param([System.IO.Stream]$Stream, [uint32]$Value)
    $Stream.WriteByte([byte](($Value -shr 24) -band 0xFF))
    $Stream.WriteByte([byte](($Value -shr 16) -band 0xFF))
    $Stream.WriteByte([byte](($Value -shr 8) -band 0xFF))
    $Stream.WriteByte([byte]($Value -band 0xFF))
}

function Read-UInt16BE {
    param([byte[]]$Data, [int]$Offset)
    return (([int]$Data[$Offset] -shl 8) -bor [int]$Data[$Offset + 1])
}

function Read-UInt32BE {
    param([byte[]]$Data, [int]$Offset)
    return (([uint32]$Data[$Offset] -shl 24) -bor ([uint32]$Data[$Offset + 1] -shl 16) -bor ([uint32]$Data[$Offset + 2] -shl 8) -bor [uint32]$Data[$Offset + 3])
}

function New-NsidOption {
    return @{ Code = 3; Data = [byte[]]@() }
}

function New-CookieOption {
    $cc = Get-RandomBytes -Count 8
    return @{ Code = 10; Data = $cc }
}

function New-EcsOption {
    param(
        [string]$IPString,
        [int]$Prefix = 24
    )
    $ipObj = [System.Net.IPAddress]::Parse($IPString)
    $raw = $ipObj.GetAddressBytes()
    $family = if ($ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 1 } else { 2 }
    $numBytes = [int][Math]::Ceiling($Prefix / 8.0)
    $ms = New-Object System.IO.MemoryStream
    Write-UInt16BE -Stream $ms -Value $family
    $ms.WriteByte([byte]$Prefix)
    $ms.WriteByte(0)
    if ($numBytes -gt 0) {
        $trunc = New-Object byte[] $numBytes
        [Array]::Copy($raw, 0, $trunc, 0, $numBytes)
        if (($Prefix % 8) -ne 0) {
            $keep = $Prefix % 8
            $mask = (0xFF -shl (8 - $keep)) -band 0xFF
            $trunc[$numBytes - 1] = $trunc[$numBytes - 1] -band [byte]$mask
        }
        $ms.Write($trunc, 0, $trunc.Length)
    }
    return @{ Code = 8; Data = $ms.ToArray() }
}

function New-DnsQueryBytes {
    param(
        [string]$QName,
        [int]$QType = 1,
        [bool]$DOBit = $false,
        [array]$Options = @(),
        [int]$QClass = 1
    )
    $tx = Get-RandomBytes -Count 2
    $ms = New-Object System.IO.MemoryStream
    # Header: TXID, Flags (RD=1 => 0x0100), QD=1, AN=0, NS=0, AR=1
    $ms.Write($tx, 0, 2)
    Write-UInt16BE -Stream $ms -Value 0x0100
    Write-UInt16BE -Stream $ms -Value 1
    Write-UInt16BE -Stream $ms -Value 0
    Write-UInt16BE -Stream $ms -Value 0
    Write-UInt16BE -Stream $ms -Value 1

    $qnBytes = Encode-DnsName -Name $QName
    $ms.Write($qnBytes, 0, $qnBytes.Length)
    Write-UInt16BE -Stream $ms -Value $QType
    Write-UInt16BE -Stream $ms -Value $QClass

    # OPT Pseudo-RR (TYPE=41)
    $optRdata = New-Object System.IO.MemoryStream
    foreach ($opt in $Options) {
        if ($null -eq $opt) { continue }
        Write-UInt16BE -Stream $optRdata -Value ([int]$opt.Code)
        $odata = [byte[]]$opt.Data
        Write-UInt16BE -Stream $optRdata -Value $odata.Length
        if ($odata.Length -gt 0) {
            $optRdata.Write($odata, 0, $odata.Length)
        }
    }
    $optBytes = $optRdata.ToArray()
    $ms.WriteByte(0) # root
    Write-UInt16BE -Stream $ms -Value 41
    Write-UInt16BE -Stream $ms -Value 1232
    $ttlFlags = if ($DOBit) { [uint32]0x00008000 } else { [uint32]0 }
    Write-UInt32BE -Stream $ms -Value $ttlFlags
    Write-UInt16BE -Stream $ms -Value $optBytes.Length
    if ($optBytes.Length -gt 0) {
        $ms.Write($optBytes, 0, $optBytes.Length)
    }

    return ,($ms.ToArray())
}

function Parse-DnsResponse {
    param([byte[]]$Data)
    if ($null -eq $Data -or $Data.Length -lt 12) {
        throw "DNS response shorter than 12 bytes"
    }
    $flags = Read-UInt16BE -Data $Data -Offset 2
    $tc = (($flags -shr 9) -band 1) -eq 1
    $rcode = $flags -band 0xF
    $qdCount = Read-UInt16BE -Data $Data -Offset 4
    $anCount = Read-UInt16BE -Data $Data -Offset 6
    $nsCount = Read-UInt16BE -Data $Data -Offset 8
    $arCount = Read-UInt16BE -Data $Data -Offset 10

    $pos = 12
    for ($i = 0; $i -lt $qdCount; $i++) {
        $dn = Decode-DnsName -Data $Data -Offset $pos
        $pos = $dn.NextOffset + 4
    }

    $answers = New-Object System.Collections.Generic.List[object]
    $hasOpt = $false
    $nsidText = ""
    $nsidHex = ""
    $serverCookie = ""
    $edeList = New-Object System.Collections.Generic.List[object]

    $sectionCounts = @(
        @{ Name = "AN"; Count = $anCount },
        @{ Name = "NS"; Count = $nsCount },
        @{ Name = "AR"; Count = $arCount }
    )

    foreach ($sec in $sectionCounts) {
        for ($i = 0; $i -lt $sec.Count; $i++) {
            $dn = Decode-DnsName -Data $Data -Offset $pos
            $pos = $dn.NextOffset
            if ($pos + 10 -gt $Data.Length) { throw "Truncated RR header" }
            $rtype = Read-UInt16BE -Data $Data -Offset $pos
            $rclass = Read-UInt16BE -Data $Data -Offset ($pos + 2)
            $rttl = Read-UInt32BE -Data $Data -Offset ($pos + 4)
            $rdlen = Read-UInt16BE -Data $Data -Offset ($pos + 8)
            $pos += 10
            if ($pos + $rdlen -gt $Data.Length) { throw "Truncated RR rdata" }
            $rdataOffset = $pos
            $rdata = New-Object byte[] $rdlen
            if ($rdlen -gt 0) {
                [Array]::Copy($Data, $pos, $rdata, 0, $rdlen)
            }
            $pos += $rdlen

            if ($sec.Name -eq "AN") {
                $ipStr = ""
                $target = ""
                $txtChunks = @()
                if (($rtype -eq 1 -and $rdlen -eq 4) -or ($rtype -eq 28 -and $rdlen -eq 16)) {
                    $ipStr = ([System.Net.IPAddress]::new($rdata)).ToString()
                } elseif ($rtype -eq 5 -or $rtype -eq 12 -or $rtype -eq 2) {
                    try {
                        $t = Decode-DnsName -Data $Data -Offset $rdataOffset
                        $target = $t.Name
                    } catch {
                    }
                } elseif ($rtype -eq 16) {
                    $tpos = 0
                    $chunks = New-Object System.Collections.Generic.List[string]
                    while ($tpos -lt $rdata.Length) {
                        $slen = [int]$rdata[$tpos]
                        $tpos++
                        if ($tpos + $slen -gt $rdata.Length) { break }
                        $chunks.Add([System.Text.Encoding]::UTF8.GetString($rdata, $tpos, $slen))
                        $tpos += $slen
                    }
                    $txtChunks = $chunks.ToArray()
                }
                $answers.Add([PSCustomObject]@{
                    Name      = $dn.Name
                    Type      = $rtype
                    TTL       = [int64]$rttl
                    IP        = $ipStr
                    Target    = $target
                    TxtChunks = $txtChunks
                })
            } elseif ($sec.Name -eq "AR" -and $rtype -eq 41 -and -not $hasOpt) {
                $hasOpt = $true
                $opos = 0
                while ($opos + 4 -le $rdata.Length) {
                    $ocode = Read-UInt16BE -Data $rdata -Offset $opos
                    $olen = Read-UInt16BE -Data $rdata -Offset ($opos + 2)
                    $opos += 4
                    if ($opos + $olen -gt $rdata.Length) { break }
                    $odata = New-Object byte[] $olen
                    if ($olen -gt 0) {
                        [Array]::Copy($rdata, $opos, $odata, 0, $olen)
                    }
                    $opos += $olen

                    if ($ocode -eq 3 -and $odata.Length -gt 0) {
                        $sb = New-Object System.Text.StringBuilder
                        $hx = New-Object System.Text.StringBuilder
                        foreach ($b in $odata) {
                            $null = $hx.Append($b.ToString("x2"))
                            if ($b -ge 32 -and $b -lt 127) {
                                $null = $sb.Append([char]$b)
                            } else {
                                $null = $sb.Append('.')
                            }
                        }
                        $nsidText = $sb.ToString()
                        $nsidHex = $hx.ToString()
                    } elseif ($ocode -eq 10 -and $odata.Length -ge 16) {
                        $hx = New-Object System.Text.StringBuilder
                        for ($k = 8; $k -lt $odata.Length; $k++) {
                            $null = $hx.Append($odata[$k].ToString("x2"))
                        }
                        $serverCookie = $hx.ToString()
                    } elseif ($ocode -eq 15 -and $odata.Length -ge 2) {
                        $ec = Read-UInt16BE -Data $odata -Offset 0
                        $et = if ($odata.Length -gt 2) { [System.Text.Encoding]::UTF8.GetString($odata, 2, $odata.Length - 2) } else { "" }
                        $en = if ($script:EdeCodeNames.ContainsKey($ec)) { $script:EdeCodeNames[$ec] } else { "Unassigned($ec)" }
                        $edeList.Add([PSCustomObject]@{ Code = $ec; Name = $en; Text = $et })
                    }
                }
            }
        }
    }

    return [PSCustomObject]@{
        RCode        = $rcode
        RCodeName    = (Get-RCodeName -RCode $rcode)
        TC           = $tc
        Answers      = $answers.ToArray()
        HasOpt       = $hasOpt
        NsidText     = $nsidText
        NsidHex      = $nsidHex
        ServerCookie = $serverCookie
        EdeList      = $edeList.ToArray()
    }
}

function Read-ExactBytes {
    param([System.IO.Stream]$Stream, [int]$Count)
    $buf = New-Object byte[] $Count
    $readTotal = 0
    while ($readTotal -lt $Count) {
        $n = $Stream.Read($buf, $readTotal, $Count - $readTotal)
        if ($n -le 0) { throw "Unexpected EOF reading DNS stream" }
        $readTotal += $n
    }
    return ,$buf
}

function Send-DnsTcp {
    param(
        [byte[]]$QueryBytes,
        [string]$Server,
        [int]$Port = 53,
        [int]$Timeout = 3000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Server, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($Timeout, $false)) {
            throw "TCP connect timeout to ${Server}:${Port}"
        }
        $client.EndConnect($iar)
        $client.ReceiveTimeout = $Timeout
        $client.SendTimeout = $Timeout
        $stream = $client.GetStream()
        $frame = New-Object byte[] ($QueryBytes.Length + 2)
        $frame[0] = [byte](($QueryBytes.Length -shr 8) -band 0xFF)
        $frame[1] = [byte]($QueryBytes.Length -band 0xFF)
        [Array]::Copy($QueryBytes, 0, $frame, 2, $QueryBytes.Length)
        $stream.Write($frame, 0, $frame.Length)
        $stream.Flush()

        $lenBytes = Read-ExactBytes -Stream $stream -Count 2
        $respLen = (([int]$lenBytes[0] -shl 8) -bor [int]$lenBytes[1])
        $respBytes = Read-ExactBytes -Stream $stream -Count $respLen
        $sw.Stop()
        $parsed = Parse-DnsResponse -Data $respBytes
        return [PSCustomObject]@{ Response = $parsed; LatencyMs = [int]$sw.ElapsedMilliseconds; Error = "" }
    } finally {
        $client.Close()
    }
}

function Send-DnsUdp {
    param(
        [byte[]]$QueryBytes,
        [string]$Server,
        [int]$Port = 53,
        [int]$Timeout = 3000
    )
    $lastErr = ""
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $udp = New-Object System.Net.Sockets.UdpClient
        try {
            $udp.Client.ReceiveTimeout = $Timeout
            $udp.Client.SendTimeout = $Timeout
            $udp.Connect($Server, $Port)
            $null = $udp.Send($QueryBytes, $QueryBytes.Length)
            $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            $respBytes = $udp.Receive([ref]$remoteEp)
            $sw.Stop()
            $parsed = Parse-DnsResponse -Data $respBytes
            if ($parsed.TC) {
                return Send-DnsTcp -QueryBytes $QueryBytes -Server $Server -Port $Port -Timeout $Timeout
            }
            return [PSCustomObject]@{ Response = $parsed; LatencyMs = [int]$sw.ElapsedMilliseconds; Error = "" }
        } catch {
            $lastErr = $_.Exception.Message
        } finally {
            $udp.Close()
        }
    }
    return [PSCustomObject]@{ Response = $null; LatencyMs = 0; Error = $lastErr }
}

function Send-DnsDoT {
    param(
        [byte[]]$QueryBytes,
        [string]$IP,
        [string]$ServerName,
        [int]$Timeout = 3000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($IP, 853, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($Timeout, $false)) {
            throw "DoT connect timeout to ${IP}:853"
        }
        $client.EndConnect($iar)
        $client.ReceiveTimeout = $Timeout
        $client.SendTimeout = $Timeout
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false)
        try {
            $ssl.AuthenticateAsClient($ServerName)
            $frame = New-Object byte[] ($QueryBytes.Length + 2)
            $frame[0] = [byte](($QueryBytes.Length -shr 8) -band 0xFF)
            $frame[1] = [byte]($QueryBytes.Length -band 0xFF)
            [Array]::Copy($QueryBytes, 0, $frame, 2, $QueryBytes.Length)
            $ssl.Write($frame, 0, $frame.Length)
            $ssl.Flush()

            $lenBytes = Read-ExactBytes -Stream $ssl -Count 2
            $respLen = (([int]$lenBytes[0] -shl 8) -bor [int]$lenBytes[1])
            $respBytes = Read-ExactBytes -Stream $ssl -Count $respLen
            $sw.Stop()
            $parsed = Parse-DnsResponse -Data $respBytes
            return [PSCustomObject]@{ Response = $parsed; LatencyMs = [int]$sw.ElapsedMilliseconds; Error = "" }
        } finally {
            $ssl.Dispose()
        }
    } catch {
        return [PSCustomObject]@{ Response = $null; LatencyMs = 0; Error = $_.Exception.Message }
    } finally {
        $client.Close()
    }
}

function Send-DnsDoH {
    param(
        [byte[]]$QueryBytes,
        [string]$Url,
        [int]$Timeout = 3000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "POST"
        $req.ProtocolVersion = [System.Net.HttpVersion]::Version11
        $req.ServicePoint.Expect100Continue = $false
        $req.ContentType = "application/dns-message"
        $req.Accept = "application/dns-message"
        $req.UserAgent = "dns-filter-audit-quiet/1.0"
        $req.Timeout = $Timeout
        $req.ReadWriteTimeout = $Timeout
        $req.ContentLength = $QueryBytes.Length

        $reqStream = $req.GetRequestStream()
        try {
            $reqStream.Write($QueryBytes, 0, $QueryBytes.Length)
        } finally {
            $reqStream.Close()
        }

        $resp = $req.GetResponse()
        try {
            $respStream = $resp.GetResponseStream()
            $ms = New-Object System.IO.MemoryStream
            $respStream.CopyTo($ms)
            $sw.Stop()
            $parsed = Parse-DnsResponse -Data ($ms.ToArray())
            return [PSCustomObject]@{ Response = $parsed; LatencyMs = [int]$sw.ElapsedMilliseconds; Error = "" }
        } finally {
            $resp.Close()
        }
    } catch {
        return [PSCustomObject]@{ Response = $null; LatencyMs = 0; Error = $_.Exception.Message }
    }
}

function Get-ReversePtrName {
    param([string]$IPString)
    $ipObj = [System.Net.IPAddress]::Parse($IPString)
    $b = $ipObj.GetAddressBytes()
    if ($ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return "$($b[3]).$($b[2]).$($b[1]).$($b[0]).in-addr.arpa"
    }
    $parts = New-Object System.Collections.Generic.List[string]
    for ($i = 15; $i -ge 0; $i--) {
        $parts.Add(($b[$i] -band 0x0F).ToString("x"))
        $parts.Add((($b[$i] -shr 4) -band 0x0F).ToString("x"))
    }
    return ([string]::Join(".", $parts) + ".ip6.arpa")
}

function Test-IPInCidr {
    param([string]$IPString, [string]$Cidr)
    try {
        $ip = [System.Net.IPAddress]::Parse($IPString)
        $parts = $Cidr.Split("/")
        $netIP = [System.Net.IPAddress]::Parse($parts[0])
        if ($ip.AddressFamily -ne $netIP.AddressFamily) { return $false }
        $prefix = [int]$parts[1]
        $ipBytes = $ip.GetAddressBytes()
        $netBytes = $netIP.GetAddressBytes()
        $fullBytes = [int][Math]::Floor($prefix / 8.0)
        $remBits = $prefix % 8
        for ($i = 0; $i -lt $fullBytes; $i++) {
            if ($ipBytes[$i] -ne $netBytes[$i]) { return $false }
        }
        if ($remBits -gt 0 -and $fullBytes -lt $ipBytes.Length) {
            $mask = (0xFF -shl (8 - $remBits)) -band 0xFF
            if (($ipBytes[$fullBytes] -band $mask) -ne ($netBytes[$fullBytes] -band $mask)) { return $false }
        }
        return $true
    } catch {
        return $false
    }
}

$script:VendorCidrs = @(
    @{ Cidr = "75.75.75.0/24"; Vendor = "Comcast Xfinity / Business DNS" },
    @{ Cidr = "75.75.76.0/24"; Vendor = "Comcast Xfinity / Business DNS" },
    @{ Cidr = "146.112.0.0/16"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Cidr = "208.67.220.0/22"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Cidr = "162.158.0.0/15"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "172.68.0.0/14"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "104.16.0.0/12"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "108.162.192.0/18"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "1.1.1.0/24"; Vendor = "Cloudflare Public DNS" },
    @{ Cidr = "1.0.0.0/24"; Vendor = "Cloudflare Public DNS" },
    @{ Cidr = "147.72.0.0/16"; Vendor = "Quad9" },
    @{ Cidr = "9.9.9.0/24"; Vendor = "Quad9" },
    @{ Cidr = "149.112.112.0/24"; Vendor = "Quad9" },
    @{ Cidr = "172.217.0.0/16"; Vendor = "Google Public DNS" },
    @{ Cidr = "172.253.0.0/16"; Vendor = "Google Public DNS" },
    @{ Cidr = "74.125.0.0/16"; Vendor = "Google Public DNS" },
    @{ Cidr = "142.250.0.0/15"; Vendor = "Google Public DNS" },
    @{ Cidr = "192.178.0.0/15"; Vendor = "Google Public DNS" },
    @{ Cidr = "8.8.8.0/24"; Vendor = "Google Public DNS" },
    @{ Cidr = "103.247.36.0/23"; Vendor = "DNSFilter" },
    @{ Cidr = "45.90.28.0/22"; Vendor = "NextDNS" },
    @{ Cidr = "185.228.168.0/23"; Vendor = "CleanBrowsing" },
    @{ Cidr = "76.76.2.0/24"; Vendor = "Control D" },
    @{ Cidr = "94.140.14.0/23"; Vendor = "AdGuard DNS" },
    @{ Cidr = "2400:cb00::/32"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "2606:4700::/32"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "2803:f800::/32"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "2a06:98c0::/29"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Cidr = "2607:f8b0::/32"; Vendor = "Google Public DNS" },
    @{ Cidr = "2001:4860::/32"; Vendor = "Google Public DNS" },
    @{ Cidr = "2a00:1450::/32"; Vendor = "Google Public DNS" },
    @{ Cidr = "2404:6800::/32"; Vendor = "Google Public DNS" },
    @{ Cidr = "2620:fe::/48"; Vendor = "Quad9" },
    @{ Cidr = "2001:5e8::/32"; Vendor = "Quad9" },
    @{ Cidr = "2620:119::/32"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Cidr = "2620:0:ccc::/48"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Cidr = "2620:0:ccd::/48"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Cidr = "2001:558::/32"; Vendor = "Comcast Xfinity / Business DNS" },
    @{ Cidr = "2a07:a8c0::/32"; Vendor = "NextDNS" },
    @{ Cidr = "2a10:50c0::/32"; Vendor = "AdGuard DNS" },
    @{ Cidr = "2606:1a40::/32"; Vendor = "Control D" }
)

$script:VendorHostPatterns = @(
    @{ Sub = "comcast"; Vendor = "Comcast Business SecurityEdge / Xfinity DNS" },
    @{ Sub = "etp.akamai"; Vendor = "Comcast SecurityEdge / Akamai Enterprise Threat Protector" },
    @{ Sub = "akamaiedge"; Vendor = "Akamai / Comcast SecurityEdge" },
    @{ Sub = "akadns"; Vendor = "Akamai DNS" },
    @{ Sub = "opendns.com"; Vendor = "Cisco Umbrella / OpenDNS" },
    @{ Sub = "umbrella.com"; Vendor = "Cisco Umbrella" },
    @{ Sub = "quad9.net"; Vendor = "Quad9" },
    @{ Sub = "cloudflare"; Vendor = "Cloudflare / Cloudflare Gateway" },
    @{ Sub = "google"; Vendor = "Google Public DNS" },
    @{ Sub = "1e100.net"; Vendor = "Google Public DNS" },
    @{ Sub = "dnsfilter.com"; Vendor = "DNSFilter" },
    @{ Sub = "nextdns.io"; Vendor = "NextDNS" },
    @{ Sub = "cleanbrowsing"; Vendor = "CleanBrowsing" },
    @{ Sub = "controld"; Vendor = "Control D" },
    @{ Sub = "adguard"; Vendor = "AdGuard DNS" },
    @{ Sub = "fortiguard"; Vendor = "Fortinet FortiGuard" },
    @{ Sub = "fortinet"; Vendor = "Fortinet FortiGuard" },
    @{ Sub = "zscaler"; Vendor = "Zscaler" }
)

function Match-VendorsByIP {
    param([string]$IPString)
    $found = New-Object System.Collections.Generic.List[string]
    if ($IPString -in @("0.0.0.0", "127.0.0.1", "::", "::1")) {
        $found.Add("Local Sinkhole / Loopback")
        return ,($found.ToArray())
    }
    foreach ($rule in $script:VendorCidrs) {
        if (Test-IPInCidr -IPString $IPString -Cidr $rule.Cidr) {
            if (-not $found.Contains($rule.Vendor)) { $found.Add($rule.Vendor) }
        }
    }
    return ,($found.ToArray())
}

function Match-VendorsByText {
    param([string]$Text)
    $found = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,($found.ToArray()) }
    $low = $Text.ToLowerInvariant()
    foreach ($p in $script:VendorHostPatterns) {
        if ($low.Contains($p.Sub) -and -not $found.Contains($p.Vendor)) {
            $found.Add($p.Vendor)
        }
    }
    return ,($found.ToArray())
}

function Get-ConfiguredDnsServersNative {
    $seen = New-Object System.Collections.Generic.HashSet[string]
    $list = New-Object System.Collections.Generic.List[string]

    $addAddr = {
        param([string]$Addr)
        if ([string]::IsNullOrWhiteSpace($Addr)) { return }
        if ($Addr.StartsWith("fec0:0:0:ffff::", [StringComparison]::OrdinalIgnoreCase)) { return }
        if ($seen.Add($Addr)) { $list.Add($Addr) }
    }

    try {
        $entries = Get-DnsClientServerAddress -ErrorAction Stop
        foreach ($e in $entries) {
            foreach ($s in $e.ServerAddresses) { & $addAddr $s }
        }
    } catch {
        foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            $props = $nic.GetIPProperties()
            foreach ($dns in $props.DnsAddresses) { & $addAddr $dns.ToString() }
        }
    }
    return ,($list.ToArray())
}

function Get-OutboundLocalIPv4 {
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Connect("8.8.8.8", 53)
        return ([System.Net.IPEndPoint]$udp.Client.LocalEndPoint).Address.ToString()
    } catch {
        return ""
    } finally {
        $udp.Close()
    }
}

# ==============================================================================
# Run Audit
# ==============================================================================
$auditWatch = [System.Diagnostics.Stopwatch]::StartNew()

if (-not $Json) {
    Write-Host "Running EDR-Quiet DNS & EDNS0 Audit (no child tools, no agent scanning)..."
}

# 1. Local Host & System DNS
$hostname = [System.Net.Dns]::GetHostName()
$outboundLocal = Get-OutboundLocalIPv4
$configuredDns = Get-ConfiguredDnsServersNative
$sysDnsV4 = ""
foreach ($s in $configuredDns) {
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($s, [ref]$parsed) -and $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $sysDnsV4 = $s
        break
    }
}
$loopbackProbe = Send-DnsUdp -QueryBytes (New-DnsQueryBytes -QName "example.com" -QType 1) -Server "127.0.0.1" -Timeout 600
$loopbackActive = ($null -ne $loopbackProbe.Response)

$hostInfo = [PSCustomObject]@{
    Hostname          = $hostname
    OutboundLocalIP   = $outboundLocal
    ConfiguredDNS     = $configuredDns
    LoopbackDNSActive = $loopbackActive
}

# 2. Resolver Egress & Public IP Reflection
$egressSpecs = New-Object System.Collections.Generic.List[object]
if ($sysDnsV4) {
    $egressSpecs.Add(@{ Target = "System DNS ($sysDnsV4)"; Transport = "UDP/53"; Addr = $sysDnsV4 })
}
$egressSpecs.Add(@{ Target = "Cloudflare 1.1.1.1"; Transport = "UDP/53"; Addr = "1.1.1.1" })
$egressSpecs.Add(@{ Target = "Google 8.8.8.8"; Transport = "UDP/53"; Addr = "8.8.8.8" })
$egressSpecs.Add(@{ Target = "Quad9 9.9.9.9"; Transport = "UDP/53"; Addr = "9.9.9.9" })
$egressSpecs.Add(@{ Target = "OpenDNS 208.67.222.222"; Transport = "UDP/53"; Addr = "208.67.222.222" })
$egressSpecs.Add(@{ Target = "Cloudflare DoH"; Transport = "DoH"; Addr = "https://cloudflare-dns.com/dns-query" })
$egressSpecs.Add(@{ Target = "Google DoH"; Transport = "DoH"; Addr = "https://dns.google/dns-query" })

function Invoke-QueryTarget {
    param([string]$QName, [int]$QType, [string]$Transport, [string]$Addr, [bool]$DOBit = $false, [array]$Options = @())
    $qbytes = New-DnsQueryBytes -QName $QName -QType $QType -DOBit $DOBit -Options $Options
    if ($Transport -eq "DoH") {
        return Send-DnsDoH -QueryBytes $qbytes -Url $Addr -Timeout $TimeoutMs
    }
    return Send-DnsUdp -QueryBytes $qbytes -Server $Addr -Timeout $TimeoutMs
}

$egressResults = New-Object System.Collections.Generic.List[object]
$uniqueEgressIPs = New-Object System.Collections.Generic.HashSet[string]

foreach ($sp in $egressSpecs) {
    $rAk = Invoke-QueryTarget -QName "whoami.ds.akahelp.net" -QType 16 -Transport $sp.Transport -Addr $sp.Addr
    $rGo = Invoke-QueryTarget -QName "o-o.myaddr.l.google.com" -QType 16 -Transport $sp.Transport -Addr $sp.Addr
    $rOd = Invoke-QueryTarget -QName "myip.opendns.com" -QType 1 -Transport $sp.Transport -Addr $sp.Addr

    $egressIP = ""
    $publicIP = ""
    $ecsSub = ""
    $maxLat = [Math]::Max($rAk.LatencyMs, [Math]::Max($rGo.LatencyMs, $rOd.LatencyMs))

    if ($null -ne $rAk.Response) {
        foreach ($ans in @($rAk.Response.Answers)) {
            if ($ans.Type -eq 16 -and @($ans.TxtChunks).Count -ge 2) {
                switch ($ans.TxtChunks[0]) {
                    "ns"  { $egressIP = $ans.TxtChunks[1] }
                    "ip"  { $publicIP = $ans.TxtChunks[1] }
                    "ecs" { $ecsSub = $ans.TxtChunks[1] }
                }
            }
        }
    }
    if ($null -ne $rGo.Response) {
        foreach ($ans in @($rGo.Response.Answers)) {
            if ($ans.Type -eq 16 -and @($ans.TxtChunks).Count -gt 0) {
                $joined = [string]::Join(" ", @($ans.TxtChunks))
                if ($joined.StartsWith("edns0-client-subnet ")) {
                    if (-not $ecsSub) { $ecsSub = $joined.Substring("edns0-client-subnet ".Length) }
                } else {
                    $tmp = $null
                    if ([System.Net.IPAddress]::TryParse($joined, [ref]$tmp)) {
                        $null = $uniqueEgressIPs.Add($joined)
                        if (-not $egressIP) { $egressIP = $joined }
                    }
                }
            }
        }
    }
    if ($null -ne $rOd.Response) {
        foreach ($ans in $rOd.Response.Answers) {
            if ($ans.IP) {
                if (-not $publicIP) { $publicIP = $ans.IP }
                break
            }
        }
    }
    if ($egressIP) { $null = $uniqueEgressIPs.Add($egressIP) }

    $err = ""
    if (-not $egressIP -and -not $publicIP -and $rAk.Error) { $err = $rAk.Error }

    $egressResults.Add([PSCustomObject]@{
        Target    = $sp.Target
        Transport = $sp.Transport
        EgressIP  = $egressIP
        PublicIP  = $publicIP
        ECSSubnet = $ecsSub
        LatencyMs = $maxLat
        Error     = $err
    })
}

# Reverse PTR attribution via DoH for each discovered egress IP
$egressAttribution = New-Object System.Collections.Generic.List[object]
foreach ($eip in ($uniqueEgressIPs | Sort-Object)) {
    $ptrName = ""
    try {
        $rev = Get-ReversePtrName -IPString $eip
        $ptrRes = Send-DnsDoH -QueryBytes (New-DnsQueryBytes -QName $rev -QType 12) -Url "https://cloudflare-dns.com/dns-query" -Timeout $TimeoutMs
        if ($null -ne $ptrRes.Response) {
            foreach ($ans in $ptrRes.Response.Answers) {
                if ($ans.Type -eq 12 -and $ans.Target) { $ptrName = $ans.Target; break }
            }
        }
    } catch {
    }
    $vendSet = New-Object System.Collections.Generic.HashSet[string]
    foreach ($v in (Match-VendorsByIP -IPString $eip)) { $null = $vendSet.Add($v) }
    foreach ($v in (Match-VendorsByText -Text $ptrName)) { $null = $vendSet.Add($v) }
    $egressAttribution.Add([PSCustomObject]@{
        IP      = $eip
        PTR     = $ptrName
        Vendors = @($vendSet | Sort-Object)
    })
}

# 3. EDNS0 Survival (NSID, COOKIE, Geo-ECS, EDE)
$nsidSpecs = @(
    @{ Target = "Cloudflare 1.1.1.1"; Transport = "UDP/53"; Addr = "1.1.1.1" },
    @{ Target = "Cloudflare DoH"; Transport = "DoH"; Addr = "https://cloudflare-dns.com/dns-query" },
    @{ Target = "Google 8.8.8.8"; Transport = "UDP/53"; Addr = "8.8.8.8" },
    @{ Target = "Google DoH"; Transport = "DoH"; Addr = "https://dns.google/dns-query" },
    @{ Target = "Quad9 9.9.9.9"; Transport = "UDP/53"; Addr = "9.9.9.9" },
    @{ Target = "OpenDNS 208.67.222.222"; Transport = "UDP/53"; Addr = "208.67.222.222" }
)
$nsidResults = New-Object System.Collections.Generic.List[object]
foreach ($sp in $nsidSpecs) {
    $r = Invoke-QueryTarget -QName "example.com" -QType 1 -Transport $sp.Transport -Addr $sp.Addr -Options @((New-NsidOption))
    $nsidVal = if ($null -ne $r.Response) { $r.Response.NsidText } else { "" }
    $nsidHex = if ($null -ne $r.Response) { $r.Response.NsidHex } else { "" }
    $nsidResults.Add([PSCustomObject]@{
        Target    = $sp.Target
        Transport = $sp.Transport
        NSID      = $nsidVal
        Hex       = $nsidHex
        Error     = $r.Error
    })
}

$cookieResults = New-Object System.Collections.Generic.List[object]
foreach ($ct in @(
    @{ Target = "Cloudflare 1.1.1.1"; Addr = "1.1.1.1" },
    @{ Target = "Google 8.8.8.8"; Addr = "8.8.8.8" },
    @{ Target = "Quad9 9.9.9.9"; Addr = "9.9.9.9" },
    @{ Target = "OpenDNS 208.67.222.222"; Addr = "208.67.222.222" }
)) {
    $r = Invoke-QueryTarget -QName "example.com" -QType 1 -Transport "UDP/53" -Addr $ct.Addr -Options @((New-CookieOption))
    $sc = if ($null -ne $r.Response) { $r.Response.ServerCookie } else { "" }
    $cookieResults.Add([PSCustomObject]@{
        Target       = $ct.Target
        HasServer    = (-not [string]::IsNullOrEmpty($sc))
        ServerCookie = $sc
        Error        = $r.Error
    })
}

$geoEcsResults = New-Object System.Collections.Generic.List[object]
foreach ($gs in @(@{ Region = "US"; IP = "8.8.8.0" }, @{ Region = "EU"; IP = "193.0.14.0" })) {
    $ecsOpt = New-EcsOption -IPString $gs.IP -Prefix 24
    $r1 = Invoke-QueryTarget -QName "o-o.myaddr.l.google.com" -QType 16 -Transport "UDP/53" -Addr "8.8.8.8" -Options @($ecsOpt)
    $r2 = Invoke-QueryTarget -QName "www.google.com" -QType 1 -Transport "UDP/53" -Addr "8.8.8.8" -Options @($ecsOpt)
    $txts = @()
    if ($null -ne $r1.Response) {
        $txts = @($r1.Response.Answers | Where-Object { $_.Type -eq 16 } | ForEach-Object { [string]::Join(" ", $_.TxtChunks) })
    }
    $ips = @()
    if ($null -ne $r2.Response) {
        $ips = @($r2.Response.Answers | Where-Object { $_.IP } | ForEach-Object { $_.IP })
    }
    $geoEcsResults.Add([PSCustomObject]@{
        Region    = $gs.Region
        SentECS   = "$($gs.IP)/24"
        MyAddrTXT = $txts
        GoogleA   = $ips
        Error     = $r1.Error
    })
}

$edeResults = New-Object System.Collections.Generic.List[object]
foreach ($et in @(@{ Target = "Cloudflare 1.1.1.1"; Addr = "1.1.1.1" }, @{ Target = "Google 8.8.8.8"; Addr = "8.8.8.8" })) {
    $r = Invoke-QueryTarget -QName "dnssec-failed.org" -QType 1 -Transport "UDP/53" -Addr $et.Addr -DOBit $true
    $edes = if ($null -ne $r.Response) { $r.Response.EdeList } else { @() }
    $rc = if ($null -ne $r.Response) { $r.Response.RCodeName } else { "" }
    $edeResults.Add([PSCustomObject]@{
        Target = $et.Target
        RCode  = $rc
        EDEs   = $edes
        Error  = $r.Error
    })
}

# 4. Policy Canaries & SafeSearch (benign only unless -IncludeCategoryTests)
function Observe-PolicyDomain {
    param([string]$CheckName, [string]$Domain, [bool]$DOBit, [string]$Transport, [string]$Addr)
    $res = Invoke-QueryTarget -QName $Domain -QType 1 -Transport $Transport -Addr $Addr -DOBit $DOBit
    if ($res.Error -or $null -eq $res.Response) {
        return [PSCustomObject]@{ RCode = ""; IPs = @(); CNAMEs = @(); MinTTL = -1; EDEs = @(); Vendors = @(); Status = "ERROR"; Error = $res.Error }
    }
    $resp = $res.Response
    $ips = @($resp.Answers | Where-Object { $_.IP } | ForEach-Object { $_.IP })
    $minTtl = -1
    foreach ($ans in @($resp.Answers)) {
        if ($ans.IP) { $minTtl = [int64]$ans.TTL; break }
    }
    $cnames = @($resp.Answers | Where-Object { $_.Type -eq 5 -and $_.Target } | ForEach-Object { $_.Target })
    $vendSet = New-Object System.Collections.Generic.HashSet[string]
    foreach ($ip in $ips) { foreach ($v in (Match-VendorsByIP -IPString $ip)) { $null = $vendSet.Add($v) } }
    foreach ($cn in $cnames) { foreach ($v in (Match-VendorsByText -Text $cn)) { $null = $vendSet.Add($v) } }
    foreach ($e in $resp.EdeList) { foreach ($v in (Match-VendorsByText -Text $e.Text)) { $null = $vendSet.Add($v) } }

    $sinkhole = $false
    foreach ($ip in $ips) { if ($ip -in @("0.0.0.0", "127.0.0.1", "::", "::1")) { $sinkhole = $true } }

    $status = "NORMAL"
    switch ($CheckName) {
        "DNSSEC Validation" {
            if ($resp.RCode -eq 2) { $status = "DNSSEC_PASS" }
            elseif ($resp.RCode -eq 0 -and @($ips).Count -gt 0) { $status = "DNSSEC_BYPASSED" }
        }
        { $_ -in @("Mozilla DoH Canary", "iCloud Private Relay", "Ad-Blocker Test (DoubleClick)", "Ad-Blocker Test (Google Ads)") } {
            if ($resp.RCode -in @(3, 5) -or $sinkhole -or @($resp.EdeList).Count -gt 0) { $status = "BLOCKED" }
        }
        "Google SafeSearch" {
            if (($ips -contains "216.239.38.120") -or @($cnames | Where-Object { $_ -like "*forcesafesearch*" }).Count -gt 0) { $status = "FORCED" }
        }
        "Bing SafeSearch" {
            if (($ips -contains "204.79.197.220") -or @($cnames | Where-Object { $_ -like "*strict.bing.com*" }).Count -gt 0) { $status = "FORCED" }
        }
        "YouTube Restricted" {
            if (@($cnames | Where-Object { $_ -like "*restrict.youtube.com*" -or $_ -like "*restrictmoderate.youtube.com*" }).Count -gt 0) { $status = "FORCED" }
        }
        "Umbrella Phishing Test" {
            if ($resp.RCode -in @(3, 5) -or $sinkhole -or @($resp.EdeList).Count -gt 0) { $status = "BLOCKED" }
            elseif (@($ips | Where-Object { $_.StartsWith("146.112.61.") }).Count -gt 0 -or @($cnames | Where-Object { $_ -like "*opendns*" -or $_ -like "*umbrella*" }).Count -gt 0) { $status = "BLOCKED" }
        }
        "Cloudflare Malware Test" {
            if ($resp.RCode -in @(3, 5) -or $sinkhole -or @($resp.EdeList).Count -gt 0) { $status = "BLOCKED" }
            elseif (@($ips | Where-Object { -not $_.StartsWith("104.18.") }).Count -gt 0) { $status = "BLOCKED" }
        }
    }

    return [PSCustomObject]@{
        RCode   = $resp.RCodeName
        IPs     = $ips
        CNAMEs  = $cnames
        MinTTL  = $minTtl
        EDEs    = $resp.EdeList
        Vendors = @($vendSet | Sort-Object)
        Status  = $status
        Error   = ""
    }
}

$policySpecs = New-Object System.Collections.Generic.List[object]
$policySpecs.Add(@{ Name = "Mozilla DoH Canary"; Domain = "use-application-dns.net"; DOBit = $false })
$policySpecs.Add(@{ Name = "iCloud Private Relay"; Domain = "mask.icloud.com"; DOBit = $false })
$policySpecs.Add(@{ Name = "Ad-Blocker Test (DoubleClick)"; Domain = "doubleclick.net"; DOBit = $false })
$policySpecs.Add(@{ Name = "Ad-Blocker Test (Google Ads)"; Domain = "pagead2.googlesyndication.com"; DOBit = $false })
$policySpecs.Add(@{ Name = "Google SafeSearch"; Domain = "www.google.com"; DOBit = $false })
$policySpecs.Add(@{ Name = "Bing SafeSearch"; Domain = "www.bing.com"; DOBit = $false })
$policySpecs.Add(@{ Name = "YouTube Restricted"; Domain = "www.youtube.com"; DOBit = $false })
$policySpecs.Add(@{ Name = "DNSSEC Validation"; Domain = "dnssec-failed.org"; DOBit = $true })
if ($IncludeCategoryTests) {
    $policySpecs.Add(@{ Name = "Umbrella Phishing Test"; Domain = "internetbadguys.com"; DOBit = $false })
    $policySpecs.Add(@{ Name = "Cloudflare Malware Test"; Domain = "malware.testcategory.com"; DOBit = $false })
}

$policyResults = New-Object System.Collections.Generic.List[object]
foreach ($ps in $policySpecs) {
    $sysObs = if ($sysDnsV4) { Observe-PolicyDomain -CheckName $ps.Name -Domain $ps.Domain -DOBit $ps.DOBit -Transport "UDP/53" -Addr $sysDnsV4 } else { $null }
    $udpObs = Observe-PolicyDomain -CheckName $ps.Name -Domain $ps.Domain -DOBit $ps.DOBit -Transport "UDP/53" -Addr "8.8.8.8"
    $dohObs = Observe-PolicyDomain -CheckName $ps.Name -Domain $ps.Domain -DOBit $ps.DOBit -Transport "DoH" -Addr "https://cloudflare-dns.com/dns-query"

    $summary = "Not filtered (normal resolution)"
    if ($ps.Name -eq "DNSSEC Validation") {
        if (($null -ne $sysObs -and $sysObs.Status -eq "DNSSEC_PASS") -or $udpObs.Status -eq "DNSSEC_PASS") {
            $summary = "Active (SERVFAIL returned on bogus DNSSEC)"
        } elseif ($null -ne $sysObs -and $sysObs.Status -eq "DNSSEC_BYPASSED") {
            $summary = "WARN: DNSSEC validation bypassed or disabled"
        } else {
            $summary = "Inconclusive"
        }
    } else {
        $sysHit = ($null -ne $sysObs -and $sysObs.Status -notin @("NORMAL", "ERROR"))
        $udpHit = ($udpObs.Status -notin @("NORMAL", "ERROR"))
        $dohHit = ($dohObs.Status -notin @("NORMAL", "ERROR"))
        if ($udpHit -and -not $dohHit) {
            $summary = "INLINE TRANSPARENT FILTER ($($udpObs.Status) on UDP/53 to 8.8.8.8, bypassed by DoH)"
        } elseif ($sysHit -and -not $udpHit) {
            $summary = "SYSTEM DNS FILTER ($($sysObs.Status) on configured DNS only)"
        } elseif ($sysHit -and $udpHit) {
            $summary = "ACTIVE ($($sysObs.Status) on System DNS & UDP/53)"
        } elseif ($dohHit) {
            $summary = "DETECTED (DoH=$($dohObs.Status))"
        }
    }

    $policyResults.Add([PSCustomObject]@{
        CheckName   = $ps.Name
        Domain      = $ps.Domain
        SystemDNS   = $sysObs
        PublicUDP88 = $udpObs
        DoHBaseline = $dohObs
        Summary     = $summary
    })
}

# 5. Encrypted DNS & TCP/53 Reachability
$reachSpecs = @(
    @{ Name = "Cloudflare DoH"; Protocol = "DoH"; Endpoint = "https://cloudflare-dns.com/dns-query"; SNI = "" },
    @{ Name = "Google DoH"; Protocol = "DoH"; Endpoint = "https://dns.google/dns-query"; SNI = "" },
    @{ Name = "OpenDNS DoH"; Protocol = "DoH"; Endpoint = "https://doh.opendns.com/dns-query"; SNI = "" },
    @{ Name = "Cloudflare DoT"; Protocol = "DoT"; Endpoint = "1.1.1.1"; SNI = "cloudflare-dns.com" },
    @{ Name = "Google DoT"; Protocol = "DoT"; Endpoint = "8.8.8.8"; SNI = "dns.google" },
    @{ Name = "Quad9 DoT"; Protocol = "DoT"; Endpoint = "9.9.9.9"; SNI = "dns.quad9.net" },
    @{ Name = "Cloudflare TCP/53"; Protocol = "TCP/53"; Endpoint = "1.1.1.1"; SNI = "" }
)
$reachResults = New-Object System.Collections.Generic.List[object]
$probeQ = New-DnsQueryBytes -QName "example.com" -QType 1
foreach ($rs in $reachSpecs) {
    $res = switch ($rs.Protocol) {
        "DoH" { Send-DnsDoH -QueryBytes $probeQ -Url $rs.Endpoint -Timeout $TimeoutMs }
        "DoT" { Send-DnsDoT -QueryBytes $probeQ -IP $rs.Endpoint -ServerName $rs.SNI -Timeout $TimeoutMs }
        "TCP/53" {
            try { Send-DnsTcp -QueryBytes $probeQ -Server $rs.Endpoint -Port 53 -Timeout $TimeoutMs }
            catch { [PSCustomObject]@{ Response = $null; LatencyMs = 0; Error = $_.Exception.Message } }
        }
    }
    $reachResults.Add([PSCustomObject]@{
        Name      = $rs.Name
        Protocol  = $rs.Protocol
        Endpoint  = $rs.Endpoint
        Reachable = ($null -ne $res.Response)
        LatencyMs = $res.LatencyMs
        Error     = $res.Error
    })
}

# ==============================================================================
# Proxy Localization & CHAOS version.bind Probes
# ==============================================================================
function Test-CachedExample {
    param([string]$ServerIP)
    $q = New-DnsQueryBytes -QName "example.com" -QType 1
    $res = Send-DnsUdp -QueryBytes $q -Server $ServerIP -Timeout $TimeoutMs
    if ($res.Error -or $null -eq $res.Response) {
        return [PSCustomObject]@{ OK = $false; Ms = -1; TTL = -1; IP = "" }
    }
    foreach ($ans in @($res.Response.Answers)) {
        if ($ans.IP) {
            return [PSCustomObject]@{ OK = $true; Ms = [int]$res.LatencyMs; TTL = [int64]$ans.TTL; IP = $ans.IP }
        }
    }
    return [PSCustomObject]@{ OK = $true; Ms = [int]$res.LatencyMs; TTL = -1; IP = "" }
}

$null = Test-CachedExample -ServerIP "8.8.8.8"
$cached88Ms = -1; $ttl88 = -1; $ip88 = ""
for ($ci = 0; $ci -lt 2; $ci++) {
    $c88 = Test-CachedExample -ServerIP "8.8.8.8"
    if ($c88.OK) {
        if ($cached88Ms -eq -1 -or $c88.Ms -lt $cached88Ms) { $cached88Ms = $c88.Ms }
        if ($c88.TTL -ge 0) { $ttl88 = $c88.TTL; $ip88 = $c88.IP }
    }
}
$c11 = Test-CachedExample -ServerIP "1.1.1.1"
$cached11Ms = if ($c11.OK) { $c11.Ms } else { -1 }
$ttl11 = if ($c11.OK) { $c11.TTL } else { -1 }
$ip11 = if ($c11.OK) { $c11.IP } else { "" }
$sharedCache = ($ip88 -and $ip11 -and ($ip88 -eq $ip11) -and ($ttl88 -gt 0) -and ($ttl11 -gt 0) -and ([Math]::Abs($ttl88 - $ttl11) -le 2))

$versionBind = ""
$chaosTargets = New-Object System.Collections.Generic.List[string]
if ($sysDnsV4) { $chaosTargets.Add($sysDnsV4) }
$chaosTargets.Add("8.8.8.8")
foreach ($ct in $chaosTargets) {
    $cq = New-DnsQueryBytes -QName "version.bind" -QType 16 -QClass 3
    $cres = Send-DnsUdp -QueryBytes $cq -Server $ct -Timeout 800
    if ($null -ne $cres.Response) {
        foreach ($ans in @($cres.Response.Answers)) {
            if ($ans.Type -eq 16 -and @($ans.TxtChunks).Count -gt 0) {
                $ver = ([string]::Join(" ", @($ans.TxtChunks))).Trim()
                if ($ver) { $versionBind = $ver; break }
            }
        }
    }
    if ($versionBind) { break }
}

$minWanMs = -1
foreach ($rc in $reachResults) {
    if ($rc.Reachable -and $rc.Protocol -in @("DoH", "DoT")) {
        if ($minWanMs -eq -1 -or $rc.LatencyMs -lt $minWanMs) { $minWanMs = $rc.LatencyMs }
    }
}

# ==============================================================================
# Synthesize Verdict
# ==============================================================================
$providerEv = @{}
$addEv = {
    param([string]$Vendor, [string]$Ev)
    if (-not $providerEv.ContainsKey($Vendor)) {
        $providerEv[$Vendor] = New-Object System.Collections.Generic.List[string]
    }
    if (-not $providerEv[$Vendor].Contains($Ev)) {
        $providerEv[$Vendor].Add($Ev)
    }
}

$egressAttrMap = @{}
foreach ($ea in $egressAttribution) { $egressAttrMap[$ea.IP] = $ea }

$upstreamSet = New-Object System.Collections.Generic.HashSet[string]
$recordUpstreamIP = {
    param([string]$IPStr)
    if (-not $IPStr) { return }
    if ($egressAttrMap.ContainsKey($IPStr)) {
        foreach ($v in @($egressAttrMap[$IPStr].Vendors)) {
            if ($v -notin @("Local Sinkhole / Loopback", "Transparent UDP/53 DNS Proxy")) { $null = $upstreamSet.Add($v) }
        }
    }
    foreach ($v in (Match-VendorsByIP -IPString $IPStr)) {
        if ($v -notin @("Local Sinkhole / Loopback", "Transparent UDP/53 DNS Proxy")) { $null = $upstreamSet.Add($v) }
    }
}

$udpTotal = 0; $udpFail = 0; $dohOk = 0
$cfUdpEgress = ""; $gUdpEgress = ""; $openDnsMissing = $false

foreach ($ep in $egressResults) {
    if ($ep.Transport -eq "UDP/53" -and -not $ep.Target.StartsWith("System DNS")) {
        $udpTotal++
        if ($ep.Error) { $udpFail++ }
    }
    if ($ep.Transport -eq "UDP/53" -and $ep.EgressIP) { & $recordUpstreamIP $ep.EgressIP }
    if ($ep.Transport -eq "DoH" -and -not $ep.Error) { $dohOk++ }
    if ($ep.Target -eq "Cloudflare 1.1.1.1") { $cfUdpEgress = $ep.EgressIP }
    if ($ep.Target -eq "Google 8.8.8.8") { $gUdpEgress = $ep.EgressIP }
    if ($ep.Target -eq "OpenDNS 208.67.222.222" -and -not $ep.PublicIP) { $openDnsMissing = $true }
    if ($ep.Target.StartsWith("System DNS") -and $ep.EgressIP) {
        $vends = if ($egressAttrMap.ContainsKey($ep.EgressIP) -and @($egressAttrMap[$ep.EgressIP].Vendors).Count -gt 0) { @($egressAttrMap[$ep.EgressIP].Vendors) } else { Match-VendorsByIP -IPString $ep.EgressIP }
        $ptr = if ($egressAttrMap.ContainsKey($ep.EgressIP)) { $egressAttrMap[$ep.EgressIP].PTR } else { "" }
        $desc = if ($ptr) { "$($ep.EgressIP) ($ptr)" } else { $ep.EgressIP }
        foreach ($v in $vends) { & $addEv $v "Configured System DNS exited upstream via $desc" }
    }
}
foreach ($g in $geoEcsResults) {
    foreach ($t in @($g.MyAddrTXT)) {
        $tmp = $null
        if ([System.Net.IPAddress]::TryParse($t, [ref]$tmp)) { & $recordUpstreamIP $t }
    }
}
$upstreamResolvers = @($upstreamSet | Sort-Object)
$multiUpstream = ($upstreamResolvers.Count -ge 2)

$nsidMap = @{}
foreach ($n in $nsidResults) { $nsidMap[$n.Target] = $n }
$cfNsidStripped = ($nsidMap["Cloudflare DoH"].NSID -and -not $nsidMap["Cloudflare 1.1.1.1"].NSID -and -not $nsidMap["Cloudflare 1.1.1.1"].Error)
$gNsidStripped = ($nsidMap["Google DoH"].NSID -and -not $nsidMap["Google 8.8.8.8"].NSID -and -not $nsidMap["Google 8.8.8.8"].Error)

$geoEcsStripped = $false
if ($geoEcsResults.Count -eq 2) {
    $us = $geoEcsResults[0]; $eu = $geoEcsResults[1]
    $usHas = @($us.MyAddrTXT | Where-Object { $_ -like "*edns0-client-subnet*" }).Count -gt 0
    $euHas = @($eu.MyAddrTXT | Where-Object { $_ -like "*edns0-client-subnet*" }).Count -gt 0
    if (-not $us.Error -and -not $eu.Error -and -not $usHas -and -not $euHas -and ([string]::Join(",", @($us.MyAddrTXT)) -eq [string]::Join(",", @($eu.MyAddrTXT)))) {
        $geoEcsStripped = $true
    }
}

$hijackedGoogle = $false
if ($gUdpEgress) {
    $vends = if ($egressAttrMap.ContainsKey($gUdpEgress) -and @($egressAttrMap[$gUdpEgress].Vendors).Count -gt 0) { @($egressAttrMap[$gUdpEgress].Vendors) } else { Match-VendorsByIP -IPString $gUdpEgress }
    $ptr = if ($egressAttrMap.ContainsKey($gUdpEgress)) { $egressAttrMap[$gUdpEgress].PTR } else { "" }
    $isGoogle = @($vends | Where-Object { $_ -like "*Google*" }).Count -gt 0
    if (-not $isGoogle) {
        $hijackedGoogle = $true
        $desc = if ($ptr) { "$gUdpEgress ($ptr)" } else { $gUdpEgress }
        if (@($vends).Count -gt 0) {
            foreach ($v in $vends) { & $addEv $v "UDP/53 to 8.8.8.8 exited upstream via $desc" }
        } else {
            & $addEv "Transparent UDP/53 DNS Proxy" "UDP/53 to 8.8.8.8 exited via unexpected IP $desc"
        }
    }
}
if ($cfUdpEgress -and $gUdpEgress -and ($cfUdpEgress -eq $gUdpEgress)) {
    $vends = if ($egressAttrMap.ContainsKey($cfUdpEgress) -and @($egressAttrMap[$cfUdpEgress].Vendors).Count -gt 0) { @($egressAttrMap[$cfUdpEgress].Vendors) } else { Match-VendorsByIP -IPString $cfUdpEgress }
    $ptr = if ($egressAttrMap.ContainsKey($cfUdpEgress)) { $egressAttrMap[$cfUdpEgress].PTR } else { "" }
    $desc = if ($ptr) { "$cfUdpEgress ($ptr)" } else { $cfUdpEgress }
    if (@($vends).Count -gt 0) {
        foreach ($v in $vends) { & $addEv $v "Both 1.1.1.1 and 8.8.8.8 UDP/53 exited upstream via $desc" }
    } else {
        & $addEv "Transparent UDP/53 DNS Proxy" "Both 1.1.1.1 and 8.8.8.8 UDP/53 exited via shared IP $desc"
    }
}

function Get-BlockSignature {
    param($Obs)
    if ($null -eq $Obs -or $Obs.Status -ne "BLOCKED") { return "" }
    $ips = @($Obs.IPs)
    $sink = $false
    foreach ($ip in $ips) { if ($ip -in @("0.0.0.0", "127.0.0.1", "::", "::1")) { $sink = $true } }
    if ($sink) {
        if ($Obs.MinTTL -eq 10) { return "AdGuard Home (default 0.0.0.0 sinkhole, TTL=10)" }
        if ($Obs.MinTTL -eq 2) { return "Pi-hole (default 0.0.0.0 sinkhole, TTL=2)" }
        if ($Obs.MinTTL -ge 0) { return "DNS Ad-Blocker Sinkhole ($($ips[0]), TTL=$($Obs.MinTTL))" }
        return "DNS Ad-Blocker Sinkhole ($($ips[0]))"
    }
    if ($Obs.RCode -eq "NXDOMAIN") { return "DNS Ad-Blocker (NXDOMAIN)" }
    return ""
}

$inlineFilter = $false
$doHCanaryBlocked = $false
$adBlockSig = ""
$summaryLines = New-Object System.Collections.Generic.List[string]
foreach ($pc in $policyResults) {
    if ($null -ne $pc.SystemDNS -and $pc.SystemDNS.Status -notin @("NORMAL", "ERROR", "DNSSEC_PASS")) {
        foreach ($v in $pc.SystemDNS.Vendors) { & $addEv $v "$($pc.CheckName) on System DNS ($($pc.SystemDNS.Status))" }
    }
    if ($null -ne $pc.PublicUDP88 -and $pc.PublicUDP88.Status -notin @("NORMAL", "ERROR", "DNSSEC_PASS")) {
        foreach ($v in $pc.PublicUDP88.Vendors) { & $addEv $v "$($pc.CheckName) on UDP/53 8.8.8.8 ($($pc.PublicUDP88.Status))" }
    }
    if ($pc.CheckName -eq "Mozilla DoH Canary" -and (($pc.PublicUDP88.Status -eq "BLOCKED") -or ($null -ne $pc.SystemDNS -and $pc.SystemDNS.Status -eq "BLOCKED")) -and $pc.DoHBaseline.Status -eq "NORMAL") {
        $doHCanaryBlocked = $true
    }
    if ($pc.CheckName.StartsWith("Ad-Blocker Test") -and -not $adBlockSig) {
        $s1 = Get-BlockSignature $pc.PublicUDP88
        if ($s1) { $adBlockSig = $s1 }
        else {
            $s2 = Get-BlockSignature $pc.SystemDNS
            if ($s2) { $adBlockSig = $s2 }
        }
    }
    if ($pc.CheckName -ne "DNSSEC Validation") {
        if ($pc.PublicUDP88.Status -notin @("NORMAL", "ERROR") -and $pc.DoHBaseline.Status -eq "NORMAL") {
            $inlineFilter = $true
            $summaryLines.Add("$($pc.CheckName): $($pc.Summary)")
        } elseif ($null -ne $pc.SystemDNS -and $pc.SystemDNS.Status -notin @("NORMAL", "ERROR")) {
            $summaryLines.Add("$($pc.CheckName): $($pc.Summary)")
        }
    }
}

$locationHint = "NONE"
$likelyEngine = ""

if ($udpTotal -gt 0 -and $udpFail -eq $udpTotal -and $dohOk -gt 0) {
    $interceptionStatus = "UDP53_BLOCKED"
    $locationHint = "UDP53_BLOCKED"
    $likelyEngine = "Network Firewall Blocking Outbound UDP/53"
    $ednsStatus = "UDP53_UNREACHABLE_USE_DOH_OR_DOT"
    $summaryLines.Add("Outbound UDP/53 is blocked while DoH is reachable.")
} elseif ($cfNsidStripped -or $gNsidStripped -or $hijackedGoogle -or $geoEcsStripped -or $inlineFilter -or ($openDnsMissing -and $dohOk -gt 0)) {
    $interceptionStatus = "TRANSPARENT_UDP53_INTERCEPTION"
    $ednsStatus = "STRIPPED_ON_UDP53_USE_DOH_OR_DOT"
    $minCached = $cached88Ms
    if ($cached11Ms -ge 0 -and ($minCached -lt 0 -or $cached11Ms -lt $minCached)) { $minCached = $cached11Ms }
    $isLocalLan = ($minCached -ge 0 -and $minCached -le 8) -or
        ($sharedCache -and $minCached -ge 0 -and $minCached -le 25) -or
        ($minCached -ge 0 -and $minWanMs -ge 20 -and ($minCached * 2) -lt $minWanMs -and $sharedCache) -or
        ($adBlockSig -like "*AdGuard Home*") -or
        ($adBlockSig -like "*Pi-hole*")
    if ($isLocalLan) {
        $locationHint = "LOCAL_LAN_PROXY"
        if ($adBlockSig -like "*AdGuard Home*") {
            $likelyEngine = "Local LAN DNS Ad-Blocker (likely AdGuard Home: 0.0.0.0 sinkhole, TTL=10)"
            $localKey = "Local LAN DNS Ad-Blocker (likely AdGuard Home)"
        } elseif ($adBlockSig -like "*Pi-hole*") {
            $likelyEngine = "Local LAN DNS Ad-Blocker (likely Pi-hole: 0.0.0.0 sinkhole, TTL=2)"
            $localKey = "Local LAN DNS Ad-Blocker (likely Pi-hole)"
        } elseif ($adBlockSig) {
            $likelyEngine = "Local LAN DNS Ad-Blocker ($adBlockSig)"
            $localKey = "Local LAN DNS Ad-Blocker"
        } elseif ($doHCanaryBlocked -and $multiUpstream) {
            $likelyEngine = "Local LAN DNS Forwarder / Ad-Blocker (e.g., AdGuard Home / Pi-hole - blocks DoH canary, multi-upstream)"
            $localKey = "Local LAN DNS Forwarder / Ad-Blocker"
        } elseif ($doHCanaryBlocked) {
            $likelyEngine = "Local LAN DNS Forwarder / Filter (blocks Mozilla DoH canary)"
            $localKey = "Local LAN DNS Forwarder / Filter"
        } else {
            $likelyEngine = "Local LAN Transparent DNS Forwarder / Cache"
            $localKey = "Local LAN Transparent DNS Forwarder"
        }
        if ($adBlockSig) { & $addEv $localKey $adBlockSig }
        if ($cached88Ms -ge 0) { & $addEv $localKey "Cached UDP/53 8.8.8.8 RTT = $cached88Ms ms (WAN DoH/DoT = $minWanMs ms)" }
        if ($sharedCache) { & $addEv $localKey "1.1.1.1 and 8.8.8.8 share cached TTL ($ttl11 vs $ttl88)" }
        if ($multiUpstream) { & $addEv $localKey ("Multi-upstream forwarding detected: " + [string]::Join(", ", $upstreamResolvers)) }
        if ($versionBind) { & $addEv $localKey "CHAOS version.bind: $versionBind" }
        $summaryLines.Add("UDP/53 is transparently intercepted on the local LAN (cached 8.8.8.8 RTT=${cached88Ms}ms vs WAN ${minWanMs}ms).")
    } else {
        $locationHint = "UPSTREAM_ISP_OR_CLOUD_PROXY"
        $likelyEngine = "ISP / Cloud Transparent DNS Proxy"
        if ($upstreamResolvers.Count -gt 0) {
            $likelyEngine += " (" + [string]::Join(" / ", $upstreamResolvers) + ")"
        }
    }
    if ($cfNsidStripped -or $gNsidStripped) {
        $summaryLines.Add("EDNS0 NSID is present over DoH but stripped on UDP/53 (inline proxy).")
    }
    if ($geoEcsStripped) {
        $summaryLines.Add("EDNS0 Client Subnet (Geo-ECS) is stripped/ignored on UDP/53.")
    }
} else {
    $interceptionStatus = "CLEAN_UDP53"
    $locationHint = "NONE"
    $likelyEngine = if ($adBlockSig) { "Configured System DNS Filter ($adBlockSig)" } else { "None (direct UDP/53)" }
    $ednsStatus = "SURVIVES_UDP53"
}

if ($summaryLines.Count -eq 0) {
    $summaryLines.Add("No DNS content blocking, SafeSearch forcing, or EDNS0 stripping detected.")
}

$suspectedProviders = New-Object System.Collections.Generic.List[object]
foreach ($k in ($providerEv.Keys | Sort-Object)) {
    $suspectedProviders.Add([PSCustomObject]@{
        Vendor   = $k
        Evidence = $providerEv[$k].ToArray()
    })
}

$proxyFingerprint = [PSCustomObject]@{
    CachedUDP88Ms          = $cached88Ms
    TTL88                  = $ttl88
    CachedUDP11Ms          = $cached11Ms
    TTL11                  = $ttl11
    SharedCacheDetected    = $sharedCache
    MinWanEncryptedMs      = $minWanMs
    MultiUpstreamForwarder = $multiUpstream
    VersionBind            = $versionBind
    BlockSignature         = $adBlockSig
    LocationHint           = $locationHint
}

# ==============================================================================
# 6. Outbound Port & PC-vs-Router Firewall Audit
# ==============================================================================
function Get-LocalFirewallInfoQuiet {
    $profilesList = New-Object System.Collections.Generic.List[object]
    $blockRulesList = New-Object System.Collections.Generic.List[object]
    $avail = $false
    $fwErr = ""

    try {
        $profs = @(Get-NetFirewallProfile -ErrorAction Stop)
        $avail = $true
        foreach ($p in $profs) {
            $defOut = if ($p.DefaultOutboundAction -eq "Block") { "Block" } else { "Allow" }
            $profilesList.Add([PSCustomObject]@{
                Name                  = [string]$p.Name
                Enabled               = [bool]$p.Enabled
                DefaultOutboundAction = $defOut
            })
        }

        $rules = @(Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue)
        foreach ($r in $rules) {
            $sf = $r | Get-NetFirewallSecurityFilter -ErrorAction SilentlyContinue
            if ($sf -and $sf.LocalUser -and $sf.LocalUser -ne "Any") { continue }
            $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            $af = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
            if ($af -and $af.Package -and $af.Package -ne "Any") { continue }
            $proto = if ($pf -and $pf.Protocol) { [string]$pf.Protocol } else { "Any" }
            $rports = if ($pf -and $pf.RemotePort) { @($pf.RemotePort | ForEach-Object { [string]$_ }) } else { @("Any") }
            $prog = if ($af -and $af.Program -and $af.Program -ne "Any") { [string]$af.Program } else { "" }
            $rname = if ($r.DisplayName) { [string]$r.DisplayName } else { [string]$r.Name }
            $blockRulesList.Add([PSCustomObject]@{
                Name        = $rname
                Protocol    = $proto
                RemotePorts = $rports
                App         = $prog
            })
        }
    } catch {
        $fwErr = $_.Exception.Message
    }

    return [PSCustomObject]@{
        Available  = $avail
        Profiles   = $profilesList.ToArray()
        BlockRules = $blockRulesList.ToArray()
        Error      = $fwErr
    }
}

function Test-FirewallRuleMatchesPort {
    param($Rule, [string]$Proto, [int]$Port)
    if ($Rule.Protocol -ne "Any" -and ($Rule.Protocol -ine $Proto)) { return $false }
    if ($Rule.App) {
        # App-specific rules only block our probe if targeting PowerShell itself
        $appBase = [System.IO.Path]::GetFileName($Rule.App)
        if ($appBase -notmatch '^(powershell|pwsh)(\.exe)?$') { return $false }
    }
    foreach ($rp in @($Rule.RemotePorts)) {
        $clean = ([string]$rp).Trim()
        if (-not $clean -or $clean -eq "*" -or $clean -ieq "Any") { return $true }
        if ($clean -match '^(\d+)-(\d+)$') {
            $lo = [int]$Matches[1]; $hi = [int]$Matches[2]
            if ($Port -ge $lo -and $Port -le $hi) { return $true }
        } elseif ($clean -match '^\d+$') {
            if ([int]$clean -eq $Port) { return $true }
        }
    }
    return $false
}

function Find-MatchingPCBlockRule {
    param($FwInfo, [string]$Proto, [int]$Port)
    foreach ($rule in @($FwInfo.BlockRules)) {
        if (Test-FirewallRuleMatchesPort -Rule $rule -Proto $Proto -Port $Port) {
            return [string]$rule.Name
        }
    }
    return ""
}

function Test-DefaultOutboundBlock {
    param($FwInfo)
    foreach ($p in @($FwInfo.Profiles)) {
        if ($p.Enabled -and $p.DefaultOutboundAction -eq "Block") { return $true }
    }
    return $false
}

function Resolve-PortHostIP {
    param([string]$HostName, [int]$Timeout)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($HostName, [ref]$parsed)) { return $HostName }
    try {
        $dohRes = Send-DnsDoH -QueryBytes (New-DnsQueryBytes -QName $HostName -QType 1) -Url "https://cloudflare-dns.com/dns-query" -Timeout $Timeout
        if ($null -ne $dohRes.Response) {
            foreach ($ans in @($dohRes.Response.Answers)) {
                if ($ans.IP) { return $ans.IP }
            }
        }
    } catch {
    }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($HostName)
        foreach ($a in $addrs) {
            if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { return $a.ToString() }
        }
        if (@($addrs).Count -gt 0) { return $addrs[0].ToString() }
    } catch {
    }
    return ""
}

function Probe-TcpPortQuiet {
    param([string]$Target, [int]$Port, [int]$Timeout)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($Timeout, $false)) {
            $sw.Stop()
            return [PSCustomObject]@{ Open = $false; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = 10060; Error = "TCP connect timeout" }
        }
        $client.EndConnect($iar)
        $sw.Stop()
        return [PSCustomObject]@{ Open = $true; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = 0; Error = "" }
    } catch {
        $sw.Stop()
        $ex = $_.Exception
        $sockCode = 0
        $cur = $ex
        while ($null -ne $cur) {
            if ($cur -is [System.Net.Sockets.SocketException]) {
                $sockCode = [int]$cur.ErrorCode
                break
            }
            $cur = $cur.InnerException
        }
        return [PSCustomObject]@{ Open = $false; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = $sockCode; Error = $ex.Message }
    } finally {
        $client.Close()
    }
}

function Probe-UdpPayloadQuiet {
    param([string]$Target, [int]$Port, [byte[]]$Payload, [int]$MinResp, [int]$Timeout)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $Timeout
        $udp.Client.SendTimeout = $Timeout
        $udp.Connect($Target, $Port)
        $null = $udp.Send($Payload, $Payload.Length)
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$ep)
        $sw.Stop()
        if ($resp.Length -lt $MinResp) {
            return [PSCustomObject]@{ Open = $false; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = 0; Error = "Short UDP response ($($resp.Length) bytes)" }
        }
        return [PSCustomObject]@{ Open = $true; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = 0; Error = "" }
    } catch {
        $sw.Stop()
        $ex = $_.Exception
        $sockCode = 0
        $cur = $ex
        while ($null -ne $cur) {
            if ($cur -is [System.Net.Sockets.SocketException]) {
                $sockCode = [int]$cur.ErrorCode
                break
            }
            $cur = $cur.InnerException
        }
        return [PSCustomObject]@{ Open = $false; LatencyMs = [int]$sw.ElapsedMilliseconds; SocketCode = $sockCode; Error = $ex.Message }
    } finally {
        $udp.Close()
    }
}

$portAudit = $null
$portAuditSummary = ""
if (-not $SkipPorts) {
    $probeTimeout = [Math]::Min($TimeoutMs, 2500)
    $targetHost = if ([string]::IsNullOrWhiteSpace($PortHost)) { "portquiz.net" } else { $PortHost.Trim() }
    $localFw = Get-LocalFirewallInfoQuiet
    $targetIP = Resolve-PortHostIP -HostName $targetHost -Timeout $probeTimeout

    $portSpecs = New-Object System.Collections.Generic.List[object]
    $defaultTcpPorts = @(
        @{ Port = 691; Service = "Barracuda VPN (TINA)" },
        @{ Port = 80; Service = "HTTP Web" },
        @{ Port = 443; Service = "HTTPS / SSL VPN" },
        @{ Port = 587; Service = "SMTP Submission" },
        @{ Port = 853; Service = "DNS-over-TLS (DoT)" },
        @{ Port = 993; Service = "IMAPS Secure Mail" },
        @{ Port = 1194; Service = "OpenVPN (TCP)" },
        @{ Port = 1723; Service = "PPTP VPN" },
        @{ Port = 3389; Service = "RDP Remote Desktop" },
        @{ Port = 4500; Service = "IPsec NAT-T Check" },
        @{ Port = 8443; Service = "Alt HTTPS / SSL VPN" }
    )
    $seenTcp = New-Object System.Collections.Generic.HashSet[int]
    foreach ($dt in $defaultTcpPorts) {
        $null = $seenTcp.Add([int]$dt.Port)
        $portSpecs.Add(@{ Port = [int]$dt.Port; Protocol = "TCP"; Service = $dt.Service; TargetHost = $targetHost; Method = "tcp" })
    }
    foreach ($ep in @($Ports)) {
        if ($ep -ge 1 -and $ep -le 65535 -and $seenTcp.Add([int]$ep)) {
            $portSpecs.Add(@{ Port = [int]$ep; Protocol = "TCP"; Service = "Custom TCP/$ep"; TargetHost = $targetHost; Method = "tcp" })
        }
    }
    $portSpecs.Add(@{ Port = 123; Protocol = "UDP"; Service = "NTP Time Sync"; TargetHost = "time.cloudflare.com"; Method = "ntp" })
    $portSpecs.Add(@{ Port = 3478; Protocol = "UDP"; Service = "STUN / VoIP / Teams"; TargetHost = "stun.cloudflare.com"; Method = "stun" })

    $ipCache = @{}
    if ($targetIP) { $ipCache[$targetHost] = $targetIP }
    foreach ($ps in $portSpecs) {
        if (-not $ipCache.ContainsKey($ps.TargetHost)) {
            $rip = Resolve-PortHostIP -HostName $ps.TargetHost -Timeout $probeTimeout
            if ($rip) { $ipCache[$ps.TargetHost] = $rip }
        }
    }

    $portResults = New-Object System.Collections.Generic.List[object]
    $defOutBlock = Test-DefaultOutboundBlock -FwInfo $localFw
    foreach ($ps in $portSpecs) {
        $dest = if ($ipCache.ContainsKey($ps.TargetHost)) { $ipCache[$ps.TargetHost] } else { $ps.TargetHost }
        $pr = switch ($ps.Method) {
            "tcp" { Probe-TcpPortQuiet -Target $dest -Port $ps.Port -Timeout $probeTimeout }
            "ntp" {
                $ntpPkt = New-Object byte[] 48
                $ntpPkt[0] = 0x1B
                Probe-UdpPayloadQuiet -Target $dest -Port $ps.Port -Payload $ntpPkt -MinResp 12 -Timeout $probeTimeout
            }
            "stun" {
                $stunPkt = New-Object byte[] 20
                $stunPkt[0] = 0x00; $stunPkt[1] = 0x01; $stunPkt[2] = 0x00; $stunPkt[3] = 0x00
                $stunPkt[4] = 0x21; $stunPkt[5] = 0x12; $stunPkt[6] = 0xA4; $stunPkt[7] = 0x42
                $txid = Get-RandomBytes -Count 12
                [Array]::Copy($txid, 0, $stunPkt, 8, 12)
                Probe-UdpPayloadQuiet -Target $dest -Port $ps.Port -Payload $stunPkt -MinResp 20 -Timeout $probeTimeout
            }
        }

        if ($pr.Open) {
            $portResults.Add([PSCustomObject]@{
                Port        = $ps.Port
                Protocol    = $ps.Protocol
                Service     = $ps.Service
                Target      = "$($ps.TargetHost):$($ps.Port)"
                Status      = "OPEN"
                Blocker     = "NONE"
                MatchedRule = ""
                LatencyMs   = $pr.LatencyMs
                Error       = ""
            })
        } else {
            $matchedRule = Find-MatchingPCBlockRule -FwInfo $localFw -Proto $ps.Protocol -Port $ps.Port
            $errLow = $pr.Error.ToLowerInvariant()
            $blocker = "ROUTER_OR_ISP (timeout/drop)"
            if ($pr.SocketCode -eq 10013 -or $errLow.Contains("access permissions") -or $errLow.Contains("access is denied")) {
                $blocker = "PC_FIREWALL"
                if (-not $matchedRule) { $matchedRule = "Local socket blocked by OS firewall/security policy (WSAEACCES 10013)" }
            } elseif ($matchedRule) {
                $blocker = "PC_FIREWALL"
            } elseif ($defOutBlock) {
                $blocker = "PC_FIREWALL"
                $matchedRule = "Windows Firewall DefaultOutboundAction=Block"
            } elseif ($pr.SocketCode -in @(10061, 10051, 10065) -or $errLow.Contains("refused") -or $errLow.Contains("unreachable")) {
                $blocker = "ROUTER_OR_ISP (active reject)"
            }
            $portResults.Add([PSCustomObject]@{
                Port        = $ps.Port
                Protocol    = $ps.Protocol
                Service     = $ps.Service
                Target      = "$($ps.TargetHost):$($ps.Port)"
                Status      = "BLOCKED"
                Blocker     = $blocker
                MatchedRule = $matchedRule
                LatencyMs   = $pr.LatencyMs
                Error       = $pr.Error
            })
        }
    }

    if ([string]::IsNullOrWhiteSpace($PortHost) -and $dohOk -gt 0) {
        $p80Down = @($portResults | Where-Object { $_.Protocol -eq "TCP" -and $_.Port -eq 80 -and $_.Status -eq "BLOCKED" -and $_.Blocker -ne "PC_FIREWALL" }).Count -gt 0
        $p443Down = @($portResults | Where-Object { $_.Protocol -eq "TCP" -and $_.Port -eq 443 -and $_.Status -eq "BLOCKED" -and $_.Blocker -ne "PC_FIREWALL" }).Count -gt 0
        if ($p80Down -and $p443Down) {
            foreach ($r in $portResults) {
                if ($r.Protocol -eq "TCP" -and $r.Status -eq "BLOCKED" -and $r.Blocker -ne "PC_FIREWALL") {
                    $r.Blocker = "TARGET_UNREACHABLE"
                }
            }
        }
    }

    $udpWarnings = New-Object System.Collections.Generic.List[string]
    foreach ($vp in @(
        @{ Port = 691; Desc = "Barracuda VPN UDP/691" },
        @{ Port = 500; Desc = "IKEv2/IPsec UDP/500" },
        @{ Port = 4500; Desc = "IPsec NAT-T UDP/4500" },
        @{ Port = 1194; Desc = "OpenVPN UDP/1194" },
        @{ Port = 51820; Desc = "WireGuard UDP/51820" }
    )) {
        $m = Find-MatchingPCBlockRule -FwInfo $localFw -Proto "UDP" -Port $vp.Port
        if ($m) { $udpWarnings.Add("$($vp.Desc) matched local Windows Firewall block rule `"$m`"") }
    }
    if ($defOutBlock) {
        $udpWarnings.Add("Windows Firewall has DefaultOutboundAction=Block on an active profile")
    }

    $pcBlk = @($portResults | Where-Object { $_.Status -eq "BLOCKED" -and $_.Blocker -eq "PC_FIREWALL" } | ForEach-Object { "$($_.Protocol)/$($_.Port)" })
    $rtrBlk = @($portResults | Where-Object { $_.Status -eq "BLOCKED" -and $_.Blocker -notin @("PC_FIREWALL", "TARGET_UNREACHABLE") } | ForEach-Object { "$($_.Protocol)/$($_.Port)" })
    $tgtBlk = @($portResults | Where-Object { $_.Status -eq "BLOCKED" -and $_.Blocker -eq "TARGET_UNREACHABLE" } | ForEach-Object { "$($_.Protocol)/$($_.Port)" })
    $openCnt = @($portResults | Where-Object { $_.Status -eq "OPEN" }).Count
    $tcp691Open = @($portResults | Where-Object { $_.Protocol -eq "TCP" -and $_.Port -eq 691 -and $_.Status -eq "OPEN" }).Count -gt 0

    if ($pcBlk.Count -eq 0 -and $rtrBlk.Count -eq 0 -and $tgtBlk.Count -eq 0 -and $udpWarnings.Count -eq 0) {
        $portAuditSummary = if ($tcp691Open) { "All $openCnt tested ports OPEN (including Barracuda VPN TCP/691)" } else { "All $openCnt tested ports OPEN" }
    } else {
        $sParts = New-Object System.Collections.Generic.List[string]
        if ($pcBlk.Count -gt 0) { $sParts.Add("Blocked by PC Firewall: " + [string]::Join(", ", $pcBlk)) }
        if ($rtrBlk.Count -gt 0) { $sParts.Add("Blocked by Router/ISP: " + [string]::Join(", ", $rtrBlk)) }
        if ($tgtBlk.Count -gt 0) { $sParts.Add("Target unreachable (DoH up): " + [string]::Join(", ", $tgtBlk)) }
        if ($udpWarnings.Count -gt 0) { $sParts.Add("$($udpWarnings.Count) local VPN UDP firewall warning(s)") }
        $portAuditSummary = [string]::Join(" | ", $sParts)
    }

    $portAudit = [PSCustomObject]@{
        TargetHost       = $targetHost
        TargetIP         = $targetIP
        LocalFirewall    = $localFw
        Results          = $portResults.ToArray()
        LocalUDPWarnings = $udpWarnings.ToArray()
        Summary          = $portAuditSummary
    }
}

$auditWatch.Stop()
$report = [PSCustomObject]@{
    Timestamp          = (Get-Date).ToString("o")
    Mode               = if ($IncludeCategoryTests) { "edr-quiet-with-category-tests" } else { "edr-quiet-default" }
    DurationMs         = [int]$auditWatch.ElapsedMilliseconds
    Host               = $hostInfo
    EgressProbes       = $egressResults.ToArray()
    EgressIPs          = $egressAttribution.ToArray()
    EDNSChecks         = [PSCustomObject]@{
        NSIDs   = $nsidResults.ToArray()
        Cookies = $cookieResults.ToArray()
        GeoECS  = $geoEcsResults.ToArray()
        EDEs    = $edeResults.ToArray()
    }
    ProxyFingerprint   = $proxyFingerprint
    PolicyChecks       = $policyResults.ToArray()
    Reachability       = $reachResults.ToArray()
    PortAudit          = $portAudit
    Verdict            = [PSCustomObject]@{
        InterceptionStatus  = $interceptionStatus
        InterceptorLocation = $locationHint
        LikelyFilterEngine  = $likelyEngine
        EdnsRoamingStatus   = $ednsStatus
        PortAuditSummary    = $portAuditSummary
        UpstreamResolvers   = $upstreamResolvers
        SuspectedProviders  = $suspectedProviders.ToArray()
        FilteringSummary    = $summaryLines.ToArray()
    }
}

if ($OutFile) {
    $jsonText = $report | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($OutFile, $jsonText, [System.Text.Encoding]::UTF8)
    if (-not $Json) { Write-Host "Saved JSON report to $OutFile" }
}

if ($Json) {
    $report | ConvertTo-Json -Depth 8
    exit 0
}

function Print-Header {
    param([string]$Title)
    Write-Host ""
    Write-Host "=============================================================================="
    Write-Host " $Title"
    Write-Host "=============================================================================="
}

function Format-Obs {
    param($Obs)
    if ($null -eq $Obs) { return "N/A" }
    if ($Obs.Error) { return "ERR" }
    $ips = @($Obs.IPs)
    if ($ips.Count -gt 0) { return "$($Obs.Status) ($($ips[0]))" }
    return "$($Obs.Status) ($($Obs.RCode))"
}

Print-Header "VERDICT SUMMARY (EDR-QUIET MODE)"
Write-Host "  Interception Status : $($report.Verdict.InterceptionStatus)"
Write-Host "  Interceptor Location: $($report.Verdict.InterceptorLocation)"
Write-Host "  Likely Filter Engine: $($report.Verdict.LikelyFilterEngine)"
Write-Host "  EDNS Roaming Status : $($report.Verdict.EdnsRoamingStatus)"
if ($report.Verdict.PortAuditSummary) {
    Write-Host "  Port Audit Summary  : $($report.Verdict.PortAuditSummary)"
}
if (@($report.Verdict.UpstreamResolvers).Count -gt 0) {
    Write-Host "  Upstream Resolvers  : $([string]::Join(', ', @($report.Verdict.UpstreamResolvers)))"
}
Write-Host "  Category Tests      : $(if ($IncludeCategoryTests) { 'Included' } else { 'Skipped (safe default)' })"
Write-Host "  Audit Duration      : $($report.DurationMs) ms"

Write-Host ""
Write-Host "  Proxy Localization Metrics:"
Write-Host "    - Cached UDP/53 8.8.8.8 RTT : $($report.ProxyFingerprint.CachedUDP88Ms) ms (TTL=$($report.ProxyFingerprint.TTL88)) | 1.1.1.1 RTT : $($report.ProxyFingerprint.CachedUDP11Ms) ms (TTL=$($report.ProxyFingerprint.TTL11))"
Write-Host "    - Min WAN DoH/DoT RTT       : $($report.ProxyFingerprint.MinWanEncryptedMs) ms | Shared Cache=$($report.ProxyFingerprint.SharedCacheDetected) | Multi-Upstream=$($report.ProxyFingerprint.MultiUpstreamForwarder)"
if ($report.ProxyFingerprint.BlockSignature) {
    Write-Host "    - Block Sinkhole Signature  : $($report.ProxyFingerprint.BlockSignature)"
}
if ($report.ProxyFingerprint.VersionBind) {
    Write-Host "    - CHAOS version.bind        : $($report.ProxyFingerprint.VersionBind)"
}

Write-Host ""
Write-Host "  Suspected Providers / Signals:"
if (@($report.Verdict.SuspectedProviders).Count -eq 0) {
    Write-Host "    - None identified"
} else {
    foreach ($sp in @($report.Verdict.SuspectedProviders)) {
        Write-Host "    * $($sp.Vendor)"
        foreach ($ev in @($sp.Evidence)) { Write-Host "        - $ev" }
    }
}

Write-Host ""
Write-Host "  Active Controls / Filtering Summary:"
foreach ($line in @($report.Verdict.FilteringSummary)) { Write-Host "    - $line" }

Print-Header "1. LOCAL HOST & SYSTEM DNS"
Write-Host "  Hostname            : $($report.Host.Hostname)"
Write-Host "  Outbound Local IP   : $(if ($report.Host.OutboundLocalIP) { $report.Host.OutboundLocalIP } else { '-' })"
Write-Host "  Configured DNS      : $([string]::Join(', ', @($report.Host.ConfiguredDNS)))"
Write-Host "  Loopback 127.0.0.1  : $($report.Host.LoopbackDNSActive)"

Print-Header "2. RESOLVER EGRESS & PUBLIC IP REFLECTION"
foreach ($ep in @($report.EgressProbes)) {
    if ($ep.Error) {
        Write-Host ("  - {0,-24} [{1,-6}] ERROR: {2}" -f $ep.Target, $ep.Transport, $ep.Error)
        continue
    }
    $eg = if ($ep.EgressIP) { $ep.EgressIP } else { "-" }
    $pub = if ($ep.PublicIP -and $ep.ECSSubnet) { "$($ep.PublicIP) / ECS $($ep.ECSSubnet)" } elseif ($ep.PublicIP) { $ep.PublicIP } elseif ($ep.ECSSubnet) { "ECS $($ep.ECSSubnet)" } else { "-" }
    Write-Host ("  - {0,-24} [{1,-6}] ({2,3} ms) Egress={3,-16} Public/ECS={4}" -f $ep.Target, $ep.Transport, $ep.LatencyMs, $eg, $pub)
}
if (@($report.EgressIPs).Count -gt 0) {
    Write-Host ""
    Write-Host "  Unique Egress IP Attribution (via DoH Reverse PTR + CIDR):"
    foreach ($ea in @($report.EgressIPs)) {
        $ptr = if ($ea.PTR) { $ea.PTR } else { "-" }
        $vstr = if (@($ea.Vendors).Count -gt 0) { [string]::Join("; ", @($ea.Vendors)) } else { "Unclassified" }
        Write-Host ("    * {0,-16} PTR={1,-36} [{2}]" -f $ea.IP, $ptr, $vstr)
    }
}

Print-Header "3. EDNS0 SURVIVAL (NSID / COOKIE / GEO-ECS / EDE)"
Write-Host "  NSID (Option 3 - UDP/53 vs DoH):"
foreach ($n in @($report.EDNSChecks.NSIDs)) {
    $val = if ($n.Error) { "ERR: $($n.Error)" } elseif ($n.NSID) { "`"$($n.NSID)`" (hex=$($n.Hex))" } else { "<none>" }
    Write-Host ("    - {0,-24} [{1,-6}] {2}" -f $n.Target, $n.Transport, $val)
}
Write-Host ""
Write-Host "  DNS Cookies (Option 10):"
foreach ($c in @($report.EDNSChecks.Cookies)) {
    $val = if ($c.Error) { "ERR: $($c.Error)" } elseif ($c.HasServer) { "Supported ($($c.ServerCookie))" } else { "<none>" }
    Write-Host ("    - {0,-24} {1}" -f $c.Target, $val)
}
Write-Host ""
Write-Host "  Geo-ECS Reflection (Option 8 via 8.8.8.8):"
foreach ($g in @($report.EDNSChecks.GeoECS)) {
    if ($g.Error) { Write-Host ("    - {0,-4} ({1}) ERR: {2}" -f $g.Region, $g.SentECS, $g.Error); continue }
    Write-Host ("    - {0,-4} ({1,-14}) myaddr=[{2}] | www.google.com=[{3}]" -f $g.Region, $g.SentECS, ([string]::Join(", ", @($g.MyAddrTXT))), ([string]::Join(", ", @($g.GoogleA))))
}
Write-Host ""
Write-Host "  Live RFC 8914 Extended DNS Errors (dnssec-failed.org, DO=1):"
foreach ($e in @($report.EDNSChecks.EDEs)) {
    if ($e.Error) { Write-Host ("    - {0,-24} ERR: {1}" -f $e.Target, $e.Error); continue }
    $edeTxt = "<none>"
    if (@($e.EDEs).Count -gt 0) {
        $edeTxt = [string]::Join("; ", (@($e.EDEs) | ForEach-Object { "Code $($_.Code) ($($_.Name)): `"$($_.Text)`"" }))
    }
    Write-Host ("    - {0,-24} RCODE={1,-8} EDE={2}" -f $e.Target, $e.RCode, $edeTxt)
}

Print-Header "4. POLICY CANARIES & SAFESEARCH"
foreach ($pc in $report.PolicyChecks) {
    Write-Host ("  - {0,-24} ({1})" -f $pc.CheckName, $pc.Domain)
    Write-Host ("      System={0,-18} | UDP/8.8.8.8={1,-18} | DoH={2,-18}" -f (Format-Obs $pc.SystemDNS), (Format-Obs $pc.PublicUDP88), (Format-Obs $pc.DoHBaseline))
    Write-Host ("      Result: {0}" -f $pc.Summary)
}

Print-Header "5. ENCRYPTED DNS & TCP/53 REACHABILITY"
foreach ($rc in $report.Reachability) {
    $st = if ($rc.Reachable) { "REACHABLE" } else { "BLOCKED/ERR" }
    $det = if ($rc.Reachable) { "$($rc.LatencyMs) ms" } else { $rc.Error }
    Write-Host ("  - {0,-20} [{1,-6}] {2,-12} ({3})" -f $rc.Name, $rc.Protocol, $st, $det)
}

if ($null -ne $report.PortAudit) {
    Print-Header "6. OUTBOUND PORT & FIREWALL AUDIT (PC vs. ROUTER/ISP)"
    $tInfo = if ($report.PortAudit.TargetIP) { "$($report.PortAudit.TargetHost) ($($report.PortAudit.TargetIP))" } else { $report.PortAudit.TargetHost }
    Write-Host "  TCP Probe Target    : $tInfo"
    if ($report.PortAudit.LocalFirewall.Available) {
        $pStrs = @($report.PortAudit.LocalFirewall.Profiles | ForEach-Object {
            $st = if ($_.Enabled) { "On" } else { "Off" }
            "$($_.Name)=$st(Out:$($_.DefaultOutboundAction))"
        })
        Write-Host ("  PC Firewall Profiles: {0} (Outbound Block Rules: {1})" -f ([string]::Join(", ", $pStrs)), @($report.PortAudit.LocalFirewall.BlockRules).Count)
    } else {
        Write-Host "  PC Firewall Profiles: Not available"
    }
    Write-Host ""
    foreach ($pr in @($report.PortAudit.Results)) {
        if ($pr.Status -eq "OPEN") {
            Write-Host ("  - {0,-3}/{1,-5} {2,-22} -> OPEN ({3} ms)" -f $pr.Protocol, $pr.Port, $pr.Service, $pr.LatencyMs)
        } else {
            $extra = if ($pr.MatchedRule) { "Rule: $($pr.MatchedRule)" } else { $pr.Error }
            Write-Host ("  - {0,-3}/{1,-5} {2,-22} -> BLOCKED [{3}] ({4})" -f $pr.Protocol, $pr.Port, $pr.Service, $pr.Blocker, $extra)
        }
    }
    if (@($report.PortAudit.LocalUDPWarnings).Count -gt 0) {
        Write-Host ""
        Write-Host "  Local VPN UDP Firewall Warnings:"
        foreach ($w in @($report.PortAudit.LocalUDPWarnings)) { Write-Host "    ! $w" }
    }
}
Write-Host ""
