use     proc_macro2::{Ident, Span, TokenStream};
use quote::{format_ident, quote};
use syn::LitStr;
use crate::snitch_gen::ExportedSymbol;

fn ptr_static(
    sym_name: &String,
    ptr_ident: &Ident
) -> TokenStream {

    quote! {
        static #ptr_ident: LazyLock<Result<NonZeroUsize, String>> = LazyLock::new(|| {

            let symbol = unsafe {
                LIBRARY
                    .get::<*const ()>(#sym_name.as_bytes())
            }.map_err(|e| format!("Failed to resolve symbol: {e}"))?;

            NonZeroUsize::new(*symbol as usize)
                .ok_or_else(|| "Resolved symbol has a null address".to_string())
        });
    }
}

#[cfg(target_arch = "x86_64")]
fn trampoline(
    idx: usize,
    sym_name: &String,
    ptr_ident: &Ident,
) -> TokenStream {

    let stub_ident = format_ident!("__snitch_stub_{}", idx);

    quote! {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        #[unsafe(export_name = #sym_name)]
        pub unsafe extern "C" fn #stub_ident() {

            std::arch::naked_asm!(
                "push rdi",                    // save all our registers
                "push rsi",
                "push rdx",
                "push rcx",
                "push r8",
                "push r9",
                "push rax",
                "sub rsp, 128",
                "movdqu [rsp + 0], xmm0",
                "movdqu [rsp + 16], xmm1",
                "movdqu [rsp + 32], xmm2",
                "movdqu [rsp + 48], xmm3",
                "movdqu [rsp + 64], xmm4",
                "movdqu [rsp + 80], xmm5",
                "movdqu [rsp + 96], xmm6",
                "movdqu [rsp + 112], xmm7",
                "mov rdi, {idx}",              // move idx into the first function argument
                "lea rsi, [rip + {real_ptr}]", // put our needed LazyLock into the second function argument
                "call {record}",               // call the snitching function
                "mov r11, rax",                // save the actual usize from the LazyLock in r11 to jump back later
                "movdqu xmm7, [rsp + 112]",    // restore all those registers from before
                "movdqu xmm6, [rsp + 96]",
                "movdqu xmm5, [rsp + 80]",
                "movdqu xmm4, [rsp + 64]",
                "movdqu xmm3, [rsp + 48]",
                "movdqu xmm2, [rsp + 32]",
                "movdqu xmm1, [rsp + 16]",
                "movdqu xmm0, [rsp + 0]",
                "add rsp, 128",
                "pop rax",
                "pop r9",
                "pop r8",
                "pop rcx",
                "pop rdx",
                "pop rsi",
                "pop rdi",
                "jmp r11",                     // jump to the usize from LazyLock now that we computed where the real function is
                idx = const #idx,
                record = sym snitch_record_call,
                real_ptr = sym #ptr_ident,
            );
        }
    }
}

fn imports() -> TokenStream {

    quote! {

        #![allow(warnings)]

        use crate::Message::Call;
        use crossbeam_channel::{bounded, Receiver, Sender};
        use dtor::dtor;
        use libloading::Library;
        use std::collections::VecDeque;
        use std::fs::OpenOptions;
        use std::fs;
        use std::io::{BufWriter, Write};
        use std::num::NonZeroUsize;
        use std::process;
        use std::sync::{LazyLock, Mutex, OnceLock};
        use std::thread::{self, JoinHandle};
        use std::time::{SystemTime, UNIX_EPOCH};
    }
}

fn consts(num: usize, symbols: &[ExportedSymbol]) -> TokenStream {

    let symbol_names: Vec<String> = symbols.into_iter()
        .map(|ExportedSymbol { name, version, .. }| {

          name.to_owned() + if let Some(version) = version { version } else { "" }

    }).collect();

    quote! {

        #[derive(Copy, Clone)]
        struct CallEvent {

            fn_idx: usize,
            timestamp_ns: u64,
        }

        #[derive(Copy, Clone)]
        enum Message {

            Call(CallEvent),
            Shutdown,
        }

        const MAX_BATCH: usize = 2048;

        static SYMBOLS: [&str; #num] = [
            #(#symbol_names),*
        ];
    }
}

fn state_lazylock(
    real_so_path: &str,
    log_file_path: &str
) -> TokenStream {

    let receiver = receiver_thread(real_so_path, log_file_path);

    quote! {

        static LIBRARY: LazyLock<Library> = LazyLock::new(|| {

            unsafe { Library::new(#real_so_path)
                .expect("SNITCH: failed to load original .so") }
        });

        static LOG_SENDER: LazyLock<Sender<Message>> = LazyLock::new(|| {

            let (tx, rx) = bounded::<Message>(MAX_BATCH);

            let _ = RECEIVER_HANDLE.set(Mutex::new(Some(#receiver)));

            tx
        });

        static RECEIVER_HANDLE: OnceLock<Mutex<Option<JoinHandle<Result<(), String>>>>> = OnceLock::new();
    }
}

fn receiver_thread(
    real_so_path: &str,
    log_file_path: &str,
) -> TokenStream {

    quote! {

        thread::spawn(move || -> Result<(), String> {

            let so_id = #real_so_path.to_string();
            let calling_process = process::id();

            let calling_process_name = fs::read_to_string("/proc/self/comm")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());

            let file = match OpenOptions::new()
                .create(true)
                .append(true)
                .open(#log_file_path)
                {
                    Ok(f) => f,
                    Err(e) => { return Err(format!("receiver could not open log: {e}")); }
                };

            let mut writer = BufWriter::with_capacity(1024 * 1024, file);
            let mut output = String::with_capacity(256 * 1024);
            let mut batch: Vec<Message> = Vec::with_capacity(MAX_BATCH);

            let mut shutting_down = false;

            loop {

                let first_msg = match rx.recv() {
                    Ok(m) => m,
                    Err(_) => break,
                };

                batch.push(first_msg);
                batch.extend(rx.try_iter());

                output.clear();
                let mut shutdown = false;

                batch.drain(..).for_each(|msg| {

                    match msg {

                        Message::Call(CallEvent { fn_idx, timestamp_ns }) => {
                            use std::fmt::Write as FmtWrite;

                            writeln!(
                                &mut output,
                                "{}\t{}\t{}\t{}\t{}",
                                calling_process,       // calling process pid
                                calling_process_name,  // calling process name
                                so_id,                 // .so path
                                SYMBOLS[fn_idx],       // function name
                                timestamp_ns,          // time of fn call
                            );
                        },

                        Message::Shutdown => shutdown = true,
                    };
                });

                match writer.get_ref().lock() {

                    Ok(_) => {

                        writer.write_all(output.as_bytes());
                        let _ = writer.get_ref().unlock();
                    }

                    Err(e) => {

                        return Err(format!("receiver could not acquire lock: {e}"));
                    }
                }

                if shutdown {

                    break;
                }
            }

            writer.flush();

            Ok(())
        })
    }
}

fn record_call() -> TokenStream {

    quote! {

        #[unsafe(no_mangle)]
        pub extern "C" fn snitch_record_call(
            fn_idx: usize,
            lock: &'static LazyLock<Result<NonZeroUsize, String>>
        ) -> usize {

            let target = match LazyLock::force(lock) {
                Ok(ptr) => ptr.get(),
                Err(err) => {
                    eprintln!("SNITCH: {err}");
                    process::abort();
                }
            };


             let _ = LOG_SENDER.send(

                Call(CallEvent {
                    fn_idx,
                    timestamp_ns:
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_nanos() as u64)
                            .unwrap_or(0),
                })
            );

            target
        }
    }
}

fn dtor() -> TokenStream {

    quote!{

        #[dtor]
        unsafe fn snitch_destructor() {


            if let Some(receiver_handle) = RECEIVER_HANDLE.get() &&          // If we never initialized it, don't do anything in the dtor
                LOG_SENDER.send(Message::Shutdown).is_ok() &&                // Making sure the line is still open while sending the shutdown signal
                let Ok(mut lock) = receiver_handle.lock() &&                 // getting a lock the receiver mutex
                let Some(handle) = lock.take() &&                            // grabbing the handle from behind the Option
                let Ok(Err(e)) = handle.join() { eprintln!("SNITCH: {e}"); } // emitting an error if the receiver threw one
        }
    }
}

fn directives(
    symbols: &[ExportedSymbol]
) -> TokenStream {

    let directives: Vec<LitStr> = symbols
        .iter()
        .enumerate()
        .filter_map(|(idx, ExportedSymbol { name, version, default })| {

            let Some(version) = version else { return None };

            Some(LitStr::new(
                &format!(
                    ".symver __snitch_stub_{idx}, {name}{}{version}",
                    if *default { "@@" } else { "@" }
                ),
                Span::call_site(),
            ))
        }).collect();

    quote!{

        std::arch::global_asm!(
            #( #directives ),*
        )
    }
}

pub fn snitch_rust_token_stream(
    real_so_path: &str,
    symbols: &[ExportedSymbol],
    log_file_path: &str,
) -> TokenStream {
    let num = symbols.len();

    let mut ptr_statics = Vec::with_capacity(num);
    let mut trampolines = Vec::with_capacity(num);

    for (idx, sym) in symbols.iter().enumerate() {
        let ptr_ident = format_ident!("REAL_PTR_{}", idx);

        ptr_statics.push(ptr_static(&sym.name, &ptr_ident));
        trampolines.push(trampoline(idx, &sym.name, &ptr_ident));
    }

    let prologue = imports();
    let directives = directives(symbols);

    let statics = consts(num, &symbols);
    let state_lazylock = state_lazylock(real_so_path, log_file_path);

    let record = record_call();

    let dtor = dtor();

    quote! {

        #prologue
        #directives

        #statics
        #(#ptr_statics)*

        #state_lazylock

        #(#trampolines)*
        #record

        #dtor
    }
}