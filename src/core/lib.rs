use bondage::*;

use pcsc::{Protocols, Scope, ShareMode};
use std::convert::Infallible;
use std::fs::File;
use std::io::Write;
use std::thread;
use std::time::Duration;

struct Card {
    card_type: CardType,
    interface: pcsc::Card,
    pub keys: Vec<Vec<u8>>,
}

//These magic bytes fill the first two writiable sectors, I do not know what they mean
const MAGIC_SECTORS: [u8; 32] = [
    0x14, 0x01, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1,
    0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1,
];

impl std::ops::Deref for Card {
    type Target = pcsc::Card;

    fn deref(&self) -> &Self::Target {
        &self.interface
    }
}

impl std::ops::DerefMut for Card {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.interface
    }
}

const MIFARE_CLASSIC_DEFAULT_KEYS: [[u8; 6]; 4] = [
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // Factory default
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // All zeros
    [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5], // Common alternative
    [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7], // Another common key
];

enum CardType {
    CLASSIC,
    ULTRALIGHT,
}

impl Card {
    fn new(interface: pcsc::Card, keys: Option<Vec<Vec<u8>>>) -> Self {
        let keys = keys.unwrap_or_else(|| {
            MIFARE_CLASSIC_DEFAULT_KEYS
                .iter()
                .map(|key| key.to_vec())
                .collect()
        });
        Card {
            interface,
            keys,
            card_type: CardType::CLASSIC,
        }
    }

    fn transmit(&self, ctx: &mut Cx<'_>, send_buffer: &[u8]) -> Result<[u8; 256], String> {
        let mut receive_buffer = [0; 256];

        let send_hex = send_buffer
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<String>>()
            .join(":");

        // console_log(ctx, &send_hex);

        let response = self
            .interface
            .transmit(send_buffer, &mut receive_buffer)
            .map_err(|e| format!("Transmit error: {}", e))?;

        match response[response.len() - 2] == 0x90 && response[response.len() - 1] == 0x00 {
            true => Ok(receive_buffer),
            false => Err(format!(
                "Command failed: 0x{:02X} 0x{:02X}\nError: 0x{:02X} 0x{:02X}",
                send_buffer[0], send_buffer[1], response[0], response[1]
            )),
        }
    }

    fn authenticate(&self, ctx: &mut Cx<'_>, sector: u8) -> NeonResult<()> {
        for key in self.keys.iter() {
            let load_key_command: &[u8] = match &self.card_type {
                CardType::CLASSIC => &[&[0xFF, 0x82, 0x00, 0x00, 0x06], key.as_slice()].concat(),
                CardType::ULTRALIGHT => todo!(),
            };

            let authenticate_command: &[u8] = match &self.card_type {
                CardType::CLASSIC => &[
                    0xFF,
                    0x86,       //command
                    0x00,       //key structure, always 0
                    0x00,       //loaded key index
                    0x05,       //data length for mifare classic auth data
                    0x01,       //version number
                    0x00,       //most significant byte memory address (always 0)
                    sector * 4, //first block of sector
                    0x60,       //mode
                    0x00,       //RFU
                ],
                CardType::ULTRALIGHT => {
                    todo!("Implement authenticate command for mifare ultralight")
                }
            };

            self.transmit(ctx, load_key_command)
                .map_err(|e| ctx.throw_error::<_, Infallible>(e).unwrap_err())?;

            if self.transmit(ctx, authenticate_command).is_ok() {
                return Ok(());
            };
        }

        ctx.throw_error("No valid key found")
    }

    fn read(&self, ctx: &mut Cx<'_>, block: u8) -> NeonResult<Vec<u8>> {
        //get the amount of bytes per block
        let bytes = match self.card_type {
            CardType::CLASSIC => 0x10,
            CardType::ULTRALIGHT => 0x04,
        };

        let read_command: &[u8] = &[0xFF, 0xB0, 0x00, block, bytes];

        let result = self
            .transmit(ctx, read_command)
            .map_err(|e| ctx.throw_error::<_, Infallible>(e).unwrap_err())?[0..bytes as usize]
            .to_vec();

        Ok(result)
    }

    fn write(&self, ctx: &mut Cx<'_>, block: u8, data: &[u8]) -> NeonResult<()> {
        let bytes = match self.card_type {
            CardType::CLASSIC => 0x10,
            CardType::ULTRALIGHT => 0x04,
        };

        let write_command: &[u8] = &[&[0xFF, 0xD6, 0x00, block, bytes], data].concat();

        self.transmit(ctx, write_command)
            .map_err(|e| ctx.throw_error::<_, Infallible>(e).unwrap_err())?;

        Ok(())
    }
}
#[main]
fn main(mut ctx: ModuleContext) {
    console_log(&mut ctx, &"TokenFlow ACR122U Test");
    console_log(&mut ctx, &"----------------------");

    // Initialize PC/SC context
    let pcsc_ctx = pcsc::Context::establish(Scope::User).map_err(|e| {
        ctx.throw_error::<_, Infallible>(format!("{}", e))
            .expect_err("guranteed")
    })?;

    // Get available readers
    let mut readers_buffer = [0; 2048]; // Buffer for reader names
    let mut readers = pcsc_ctx.list_readers(&mut readers_buffer).map_err(|_| {
        ctx.throw_error::<_, Infallible>("can not list readers")
            .unwrap_err()
    })?;

    let acr122u = readers
        .find(|r| r.to_string_lossy().contains("ACR122"))
        .ok_or_else(|| {
            ctx.throw_error::<_, Infallible>("No ACR122U reader found!")
                .unwrap_err()
        })?;

    console_log(&mut ctx, &"Selected ACR122U reader");

    console_log(
        &mut ctx,
        &"Waiting for cards... (place card on reader and hold it steady)",
    );
    console_log(&mut ctx, &"Press Ctrl+C to quit");

    //wait for a card connection
    let card = loop {
        match pcsc_ctx.connect(acr122u, ShareMode::Shared, Protocols::ANY) {
            Ok(interface) => break Card::new(interface, None),
            Err(_) => (),
        }
        thread::sleep(Duration::from_millis(500));
    };

    let mut dump: Vec<u8> = vec![];

    for sector in 0..16 {
        card.authenticate(&mut ctx, sector)?;

        for block in 0..4 {
            let address = (sector * 4) + block;
            let mut result = card.read(&mut ctx, address)?;
            let block_hex = result
                .iter()
                .map(|b| format!("{:02X}", b))
                // .map(|b| format!("{}", *b as char))
                .collect::<Vec<String>>()
                .join("");
            dump.append(&mut result);
            // console_log(&mut ctx, &block_hex);
        }
    }

    let mut f = File::create("./dump.bin").unwrap();

    f.write(&dump);

    let vcard: &[u8] = include_bytes!("./example.vcard");
    let mime: &[u8] = b"text/vcard";

    let record_header: &[u8] = &[
        //record header (1 byte)
        //0b11010010
        //MB:1;Message begin flag
        //ME:1;Message end flag
        //CF:0;Data chunk flag
        //IL:0;ID field present flag
        //TNF; 0x20//FLAG THAT TYPE IS A MIME TYPE
        0b11010010,
        mime.len().to_le_bytes()[0],  //TYPE LENGTH (1 byte)
        vcard.len().to_le_bytes()[0], //PAYLOAD LENGTH (1 byte)
    ];

    //length of the ndef message (type + payload + record header)
    let message_length = record_header[1] + record_header[2] + 3; //1byte header, 1byte vcard length, 1byte 

    let message_header: &[u8] = &[0x03, message_length];

    //HEADER
    //PAYLOAD: VCARD; 84 bytes
    //03; 0b00000011 message header
    //61; 97d total record length

    //d2;
    //0a; 10d //TYPE LENGTH
    //54; 84d //PAYLOAD LENGTH

    let message: &[u8] = &[&MAGIC_SECTORS, message_header, record_header, mime, vcard, &[0xfe]].concat();

    let security_a: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x77, 0x88, 0xc1, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    let security_b: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x07, 0x88, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    let mut cur_byte = 0;
    'outer: for sector in 0..16 {
        card.authenticate(&mut ctx, sector)?;

        for block in 0..4 {
            let address = (sector * 4) + block;

            if address == 0 {
                //do not write into UUID block
                continue;
            }

            if block == 3 {
                if sector == 0 {
                    console_log(&mut ctx, &"first sec sector");
                    console_log(&mut ctx, &(address as f64));
                    // card.write(&mut ctx, address, security_a)?;
                } else {
                    console_log(&mut ctx, &(address as f64));
                    // card.write(&mut ctx, address, security_b)?;
                }
                continue;
            }

            if cur_byte >= message.len() {
                continue;
            };

            //write
            let mut data = [0u8; 16];

            for i in 0..data.len() {
                data[i] = *message.get(cur_byte + i).unwrap_or(&0);
            }

            card.write(&mut ctx, address, &data)?;
            // console_log(&mut ctx, &data);

            cur_byte = cur_byte + 16;
        }
    }

    // for sector in 1..16 {
    //     card.authenticate(&mut ctx, sector)?;

    //     for block in 0..3 {
    //         let address = (sector * 4) + block;
    //         let result = card.read(&mut ctx, address)?;
    //         let block_hex = result
    //             .iter()
    //             .map(|b| format!("{:02X}", b))
    //             // .map(|b| format!("{}", *b as char))
    //             .collect::<Vec<String>>()
    //             .join("");
    //         console_log(&mut ctx, &block_hex);
    //     }
    // }
}
