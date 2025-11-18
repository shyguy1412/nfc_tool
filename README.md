# NFC Card Writer

<https://github.com/cesco345/acr122u_test/blob/main/README.md>

Linux dependencies:
pcscd pcsc-tools libccid

udev rules:
`sudo nano /etc/udev/rules.d/92-acr122.rules`

```txt
# ACR122U reader
SUBSYSTEM=="usb", ATTRS{idVendor}=="072f", ATTRS{idProduct}=="2200", GROUP="plugdev", MODE="0660"
```

verify with: `pcsc_scan`

<https://docs.springcard.com/books/SpringCore/PCSC_Operation/APDU_Interpreter/Standard_instructions>

CLASSIC MEMORY LAYOUT:
<https://support.ccs.com.ph/portal/en/kb/articles/mifare-classic-1k-memory-structure>


LOAD KEY:
FF:82:KS:KI:KL:{KEY; default FF:FF:FF:FF:FF:FF}

FF:82; LOAD KEY COMMAND
KS: Key structure;always 00
KI: Key Index; volatile slot to load the key in; 00-1F
KL: Key Length; usually 06
KEY: KL bytes for the key

AUTHENTICATE:
FF:86:KS:KI:LC:{DATA}

FF:86; AUTHENTICATE COMMAND
KS: Key structure; always 00
KI: Key Index; slot to load key from
LC: data length; 05 for CLASSIC
DATA: vendor specific

for Mifare Classic:
01:M1:M2:MD:00

01: Version
M1: block number most significant byte (classic always 00)
M2: first block of the sector
MD: mode; usually 60
00: RFU (reserved for future use);should be 00

READ:
FF:B0:M1:M2:BY

FF:B0; READ COMMAND
M1: ADDRESS BYTE 1 (CLASSIC 00)
M2: ADDRESS BYTE 2 (CLASSIC 00-3F)
BY: Bytes per block (ULTRALIGHT 04; CLASSIC 10;)

WRITE:
FF:D6:M1:M2:BY:{16 bytes of data}

FF:D6; WRITE COMMAND
M1: ADDRESS BYTE 1 (CLASSIC 00)
M2: ADDRESS BYTE 2 (CLASSIC 00-3F; NOTE THE SECURITY BLOCKS!)
BY: Bytes to write (CLASIC 10, 30, F0;)


https://freemindtronic.com/wp-content/uploads/2022/02/NFC-Data-Exchange-Format-NDEF.pdf