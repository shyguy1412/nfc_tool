#![feature(prelude_import)]
#[prelude_import]
use std::prelude::rust_2024::*;
#[macro_use]
extern crate std;
use bind::*;
use neon::result::Throw;
use pcsc::{Protocols, Scope, ShareMode};
use std::convert::Infallible;
use std::error::Error;
use std::fmt::format;
use std::thread;
use std::time::Duration;
struct Card {
    card_type: CardType,
    interface: pcsc::Card,
    pub keys: Vec<Vec<u8>>,
}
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
const MIFARE_CLASSIC_DEFAULT_KEYS: [[u8; 6]; 2] = [
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
];
enum CardType {
    CLASSIC,
    ULTRALIGHT,
}
impl Card {
    fn new(interface: pcsc::Card, keys: Option<Vec<Vec<u8>>>) -> Self {
        let keys = keys
            .unwrap_or_else(|| {
                MIFARE_CLASSIC_DEFAULT_KEYS.iter().map(|key| key.to_vec()).collect()
            });
        Card {
            interface,
            keys,
            card_type: CardType::CLASSIC,
        }
    }
    fn load_keys(&self, ctx: &mut Cx<'_>) -> NeonResult<()> {
        for (idx, key) in self.keys.iter().enumerate() {
            let idx = idx.to_le_bytes()[0];
            let key_len = key.len().to_le_bytes()[0];
            let load_key_command: &[u8] = &[0xFF, 0x82, 0x00, idx, key_len];
            let send_buffer: &[u8] = &[load_key_command, key].concat();
            self.transmit(ctx, send_buffer)
                .map_err(|e| ctx.throw_error::<_, Infallible>(e).unwrap_err())?;
        }
        Ok(())
    }
    fn transmit(
        &self,
        ctx: &mut Cx<'_>,
        send_buffer: &[u8],
    ) -> Result<[u8; 256], String> {
        let mut receive_buffer = [0; 256];
        let send_hex = send_buffer
            .iter()
            .map(|b| ::alloc::__export::must_use({
                let res = ::alloc::fmt::format(format_args!("{0:02X}", b));
                res
            }))
            .collect::<Vec<String>>()
            .join(":");
        let response = self
            .interface
            .transmit(send_buffer, &mut receive_buffer)
            .map_err(|e| ::alloc::__export::must_use({
                let res = ::alloc::fmt::format(format_args!("Transmit error: {0}", e));
                res
            }))?;
        match response[response.len() - 2] == 0x90
            && response[response.len() - 1] == 0x00
        {
            true => Ok(receive_buffer),
            false => {
                Err(
                    ::alloc::__export::must_use({
                        let res = ::alloc::fmt::format(
                            format_args!(
                                "Command failed: 0x{0:02X} 0x{1:02X}",
                                send_buffer[0],
                                send_buffer[1],
                            ),
                        );
                        res
                    }),
                )
            }
        }
    }
    fn authenticate(&self, ctx: &mut Cx<'_>, sector: u8) -> NeonResult<()> {
        for idx in 0..self.keys.len().to_le_bytes()[0] {
            let authenticate_command: &[u8] = match &self.card_type {
                CardType::CLASSIC => {
                    &[0xFF, 0x86, 0x00, idx, 0x05, 0x01, 0x00, sector * 4, 0x60, 0x00]
                }
                CardType::ULTRALIGHT => {
                    ::core::panicking::panic_fmt(
                        format_args!(
                            "not yet implemented: {0}",
                            format_args!(
                                "Implement authenticate command for mifare ultralight",
                            ),
                        ),
                    );
                }
            };
            if self.transmit(ctx, authenticate_command).is_ok() {
                return Ok(());
            }
        }
        ctx.throw_error("No valid key found")
    }
    fn load_and_authenticate(&self, ctx: &mut Cx<'_>, sector: u8) -> NeonResult<()> {
        self.load_keys(ctx)?;
        self.authenticate(ctx, sector)
    }
    fn read(&self, ctx: &mut Cx<'_>, block: u8) -> NeonResult<Vec<u8>> {
        let bytes = match self.card_type {
            CardType::CLASSIC => 0x10,
            CardType::ULTRALIGHT => 0x04,
        };
        let read_command: &[u8] = &[0xFF, 0xB0, 0x00, block, bytes];
        let result = self
            .transmit(ctx, read_command)
            .map_err(|e| {
                ctx.throw_error::<_, Infallible>(e).unwrap_err()
            })?[0..bytes as usize]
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
fn main(mut ctx: ModuleContext) -> NeonResult<()> {
    {
        #[used]
        #[unsafe(link_section = "linkme_MAIN")]
        #[allow(non_upper_case_globals)]
        static _LINKME_ELEMENT___NEON_MAIN__main: fn(
            cx: neon::context::ModuleContext,
        ) -> neon::result::NeonResult<()> = {
            #[allow(clippy::no_effect_underscore_binding)]
            unsafe fn __typecheck(_: neon::macro_internal::linkme::__private35::Void) {
                #[allow(clippy::ref_option_ref)]
                let __new = || -> fn() -> &'static fn(
                    cx: neon::context::ModuleContext,
                ) -> neon::result::NeonResult<()> {
                    || &_LINKME_ELEMENT___NEON_MAIN__main
                };
                unsafe {
                    neon::macro_internal::linkme::DistributedSlice::private_typecheck(
                        neon::macro_internal::MAIN,
                        __new(),
                    );
                }
            }
            __NEON_MAIN__main
        };
        fn __NEON_MAIN__main(
            cx: neon::context::ModuleContext,
        ) -> neon::result::NeonResult<()> {
            main(cx)
        }
    }
    {
        let event_system = EVENT_SYSTEM.lock().unwrap();
        event_system
            .set(EventSystem::new(ctx.channel()))
            .expect("Need to be able to initialize EventSystem");
        drop(event_system);
        for (name, function) in JS_EXPORTS {
            ctx.export_function(name, function)?;
        }
        ctx.export_function(
            "setEventListener",
            |mut ctx: FunctionContext| {
                let callback = ctx.argument::<JsFunction>(0)?.root(&mut ctx);
                EVENT_SYSTEM.set_event_listener(callback);
                Ok(ctx.undefined())
            },
        )?;
        {
            console_log(&mut ctx, &"TokenFlow ACR122U Test");
            console_log(&mut ctx, &"----------------------");
            let pcsc_ctx = pcsc::Context::establish(Scope::User)
                .map_err(|e| {
                    ctx.throw_error::<
                            _,
                            Infallible,
                        >(
                            ::alloc::__export::must_use({
                                let res = ::alloc::fmt::format(format_args!("{0}", e));
                                res
                            }),
                        )
                        .expect_err("guranteed")
                })?;
            let mut readers_buffer = [0; 2048];
            let mut readers = pcsc_ctx
                .list_readers(&mut readers_buffer)
                .map_err(|_| {
                    ctx.throw_error::<_, Infallible>("can not list readers").unwrap_err()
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
            let card = loop {
                match pcsc_ctx.connect(acr122u, ShareMode::Shared, Protocols::ANY) {
                    Ok(interface) => break Card::new(interface, None),
                    Err(_) => {}
                }
                thread::sleep(Duration::from_millis(500));
            };
            card.load_keys(&mut ctx)?;
            for sector in 0..16 {
                card.authenticate(&mut ctx, sector)?;
                for block in 0..4 {
                    let address = (sector * 4) + block;
                    let result = card.read(&mut ctx, address)?;
                    let block_hex = result
                        .iter()
                        .map(|b| ::alloc::__export::must_use({
                            let res = ::alloc::fmt::format(format_args!("{0:02X}", b));
                            res
                        }))
                        .collect::<Vec<String>>()
                        .join("");
                    console_log(&mut ctx, &block_hex);
                }
            }
            let vcard = b"BEGIN:VCARD\nVERSION:4.0\nFN:Simon Perreault\nN:Perreault;Simon;;;ing. jr,M.Sc.\nBDAY:--0203\nGENDER:M\nEMAIL;TYPE=work:simon.perreault@viagenie.ca\nEND:VCARD";
        }
        Ok(())
    }
}
