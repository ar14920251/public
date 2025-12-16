<#
.SYNOPSIS
Converts a file to Base64 and then "cloaks" it using a custom cipher array.

.DESCRIPTION
The script reads the content of a payload file, encodes it in Base64,
and then uses the characters of the Base64 string as indices to select
corresponding lines from a separate cipher file. The result is a
"cloaked" string or file where each Base64 character is replaced by a
string from the cipher file.

.PARAMETER PayloadFilename
The path to the file to be "cloaked" (encoded and mapped).

.PARAMETER CipherFilename
The path to the cipher file. This file must contain 64 or more lines,
each line being the string that will replace a Base64 character.

.PARAMETER OutputFilename
(Optional) The path to the file where the cloaked output will be written.
If omitted, the output will be printed to the console.

.EXAMPLE
.\cloakify.ps1 -PayloadFilename ".\secret.txt" -CipherFilename ".\cipher.txt"
# Prints the cloaked output to the console.

.EXAMPLE
.\cloakify.ps1 -PayloadFilename ".\malware.exe" -CipherFilename ".\cipher.txt" -OutputFilename ".\cloaked_data.txt"
# Writes the cloaked output to 'cloaked_data.txt'.
#>
function Cloakify-Data {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$PayloadFilename,

        [Parameter(Mandatory=$true)]
        [string]$CipherFilename,

        [string]$OutputFilename
    )

    $Base64Charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+="
    
    Write-Verbose "Reading payload file: '$PayloadFilename'"
    try {
        $payloadRaw = [System.IO.File]::ReadAllBytes($PayloadFilename)
        $payloadB64 = [System.Convert]::ToBase64String($payloadRaw)
    }
    catch {
        Write-Error "!!! Oh noes! Problem reading payload '$PayloadFilename'. Verify the file path."
        return
    }

    Write-Verbose "Reading cipher file: '$CipherFilename'"
    try {
        $cipherArray = Get-Content -Path $CipherFilename -Raw | ConvertFrom-Csv -Delimiter "`n" -Header CipherLine | Select-Object -ExpandProperty CipherLine
    }
    catch {
        Write-Error "!!! Oh noes! Problem reading cipher '$CipherFilename'. Verify the location of the cipher file."
        return
    }

    $cipherArray = $cipherArray | Where-Object { $_ -ne $null -and $_.Trim() -ne "" }
    
    if ($cipherArray.Count -lt 64) {
        Write-Warning "Cipher file '$CipherFilename' contains $($cipherArray.Count) lines. A full Base64 charset requires 64 lines."
    }

    Write-Verbose "Processing Base64 payload and applying cipher..."
    $cloakedOutput = @()
    
    foreach ($char in $payloadB64.ToCharArray()) {
        $charString = [string]$char
        if ($charString -ne "`n" -and $charString -ne "`r") {
            $index = $Base64Charset.IndexOf($charString)
            
            if ($index -ge 0) {
                if ($index -lt $cipherArray.Count) {
                    $cloakedOutput += $cipherArray[$index]
                } else {
                    Write-Warning "Character '$charString' (index $index) is out of bounds for the cipher array (size $($cipherArray.Count)). Skipping."
                }
            } else {
                Write-Warning "Character '$charString' not found in the Base64 charset. Skipping."
            }
        }
    }

    if ($OutputFilename) {
        Write-Verbose "Writing cloaked output to file: '$OutputFilename'"
        try {
            $cloakedOutput | Out-File -FilePath $OutputFilename -Encoding UTF8
            Write-Host "✅ Successfully wrote cloaked data to '$OutputFilename'"
        }
        catch {
            Write-Error "!!! Oh noes! Problem opening or writing to file '$OutputFilename'. $($_.Exception.Message)"
        }
    }
    else {
        $cloakedOutput
    }
}
if ($args.Count -lt 2 -or $args.Count -gt 3) {
    Write-Host "usage: .\cloakify.ps1 <payloadFilename> <cipherFilename> [outputFilename]"
    Exit 1
} else {
    # The $args array contains the command-line arguments in order
    # The argument names in the function call must match the parameter names
    Cloakify-Data -PayloadFilename $args[0] -CipherFilename $args[1] -OutputFilename $args[2]
}
