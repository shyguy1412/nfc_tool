#!/bin/bash

# Load the default key
opensc-tool --reader 0 --send-apdu FF:82:00:00:06:FF:FF:FF:FF:FF:FF
# opensc-tool --reader 0 --send-apdu FF:82:00:00:06:A0:A1:A2:A3:A4:A5

# Loop through all sectors
for sector in {0..15}
do
    echo "Reading Sector $sector:"

    # Calculate the first block in this sector
    first_block=$((sector * 4))

    # Authenticate with Key A
    echo " Authenticating..."
    opensc-tool --reader 0 --send-apdu FF:86:00:00:05:01:00:$(printf "%02x" $first_block):60:00

    # Read all 4 blocks in this sector
    for offset in {0..3}
    do
        block=$((first_block + offset))
        echo " Reading Block $block:"
        opensc-tool --reader 0 --send-apdu FF:B0:00:$(printf "%02x" $block):10
    done
    echo ""
done