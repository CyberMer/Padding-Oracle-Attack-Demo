use clap::Parser;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedMessage {
    ciphertext: Vec<u8>,
    iv: Vec<u8>,
    sender: String,
    message: String,
    timestamp: u64,
}

#[derive(Parser)]
#[command(name = "eve_sniffer")]
#[command(about = "Eve - Network sniffer and padding oracle attacker")]
struct Args {
    #[arg(short = 'a', long, default_value = "127.0.0.1:8080")]
    alice_port: String,

    #[arg(short = 'b', long, default_value = "127.0.0.1:8081")]
    bob_address: String,

    #[arg(long)]
    verbose: bool,
}

struct EveSniffer {
    alice_port: String,
    bob_address: String,
    verbose: bool,
    intercepted_messages: Arc<Mutex<Vec<EncryptedMessage>>>,
}

impl EveSniffer {
    fn new(alice_port: String, bob_address: String, verbose: bool) -> Self {
        EveSniffer {
            alice_port,
            bob_address,
            verbose,
            intercepted_messages: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn start(&self) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(&self.alice_port).await?;
        
        if self.verbose {
            println!("🕵️‍♀️ Eve's MITM proxy listening on: {}", self.alice_port);
            println!("📡 Forwarding traffic to Bob at: {}", self.bob_address);
            println!("🎯 Ready to intercept encrypted communications...");
        }

        // Start attack launcher in background
        let attack_sniffer = EveSniffer {
            alice_port: self.alice_port.clone(),
            bob_address: self.bob_address.clone(),
            verbose: self.verbose,
            intercepted_messages: self.intercepted_messages.clone(),
        };
        tokio::spawn(async move {
            attack_sniffer.launch_attacks().await;
        });

        loop {
            let (alice_stream, addr) = listener.accept().await?;
            
            if self.verbose {
                println!("🔗 Intercepted connection from Alice: {}", addr);
            }

            // Connect to real Bob and proxy the connection
            let bob_address = self.bob_address.clone();
            let intercepted_messages = self.intercepted_messages.clone();
            let verbose = self.verbose;
            
            tokio::spawn(async move {
                match TcpStream::connect(&bob_address).await {
                    Ok(bob_stream) => {
                        if let Err(e) = Self::proxy_connection(alice_stream, bob_stream, intercepted_messages, verbose).await {
                            if verbose {
                                println!("👋 Connection closed: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        if verbose {
                            println!("❌ Failed to connect to Bob: {}", e);
                        }
                    }
                }
            });
        }
    }

    async fn proxy_connection(
        alice_stream: TcpStream,
        bob_stream: TcpStream,
        intercepted_messages: Arc<Mutex<Vec<EncryptedMessage>>>,
        verbose: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (alice_read, alice_write) = alice_stream.into_split();
        let (bob_read, bob_write) = bob_stream.into_split();
        
        // Forward Alice -> Bob with interception
        let alice_to_bob = {
            let intercepted_messages = intercepted_messages.clone();
            tokio::spawn(async move {
                Self::forward_alice_to_bob(alice_read, bob_write, intercepted_messages, verbose).await
            })
        };
        
        // Forward Bob -> Alice
        let bob_to_alice = tokio::spawn(async move {
            Self::forward_bob_to_alice(bob_read, alice_write, verbose).await
        });
        
        // Wait for either direction to complete
        tokio::select! {
            result = alice_to_bob => {
                if let Err(e) = result {
                    return Err(e.into());
                }
            },
            result = bob_to_alice => {
                if let Err(e) = result {
                    return Err(e.into());
                }
            },
        }
        
        Ok(())
    }

    async fn forward_alice_to_bob(
        mut alice_read: tokio::net::tcp::OwnedReadHalf,
        mut bob_write: tokio::net::tcp::OwnedWriteHalf,
        intercepted_messages: Arc<Mutex<Vec<EncryptedMessage>>>,
        verbose: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        loop {
            // Read length prefix (4 bytes)
            let mut len_bytes = [0u8; 4];
            match alice_read.read_exact(&mut len_bytes).await {
                Ok(_) => {},
                Err(_) => break, // Connection closed
            }
            
            let msg_len = u32::from_be_bytes(len_bytes) as usize;
            
            // Read message data
            let mut msg_data = vec![0u8; msg_len];
            alice_read.read_exact(&mut msg_data).await?;
            
            // Try to parse as EncryptedMessage
            if let Ok(message_str) = std::str::from_utf8(&msg_data) {
                if let Ok(encrypted_msg) = serde_json::from_str::<EncryptedMessage>(message_str) {
                    if verbose {
                        println!("📦 INTERCEPTED MESSAGE:");
                        println!("   From: {}", encrypted_msg.sender);
                        println!("   IV: {}", hex::encode(&encrypted_msg.iv));
                        println!("   Ciphertext: {}", hex::encode(&encrypted_msg.ciphertext));
                        println!("   Timestamp: {}", encrypted_msg.timestamp);
                    }
                    
                    // Store for attack
                    intercepted_messages.lock().unwrap().push(encrypted_msg);
                }
            }
            
            // Forward to Bob (length + data)
            bob_write.write_all(&len_bytes).await?;
            bob_write.write_all(&msg_data).await?;
        }
        
        Ok(())
    }

    async fn forward_bob_to_alice(
        mut bob_read: tokio::net::tcp::OwnedReadHalf,
        mut alice_write: tokio::net::tcp::OwnedWriteHalf,
        verbose: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        loop {
            // Read length prefix (4 bytes)
            let mut len_bytes = [0u8; 4];
            match bob_read.read_exact(&mut len_bytes).await {
                Ok(_) => {},
                Err(_) => break,
            }
            
            let response_len = u32::from_be_bytes(len_bytes) as usize;
            
            // Read response data
            let mut response_data = vec![0u8; response_len];
            bob_read.read_exact(&mut response_data).await?;
            
            if verbose {
                if let Ok(response) = std::str::from_utf8(&response_data) {
                    println!("📨 Bob's response: {}", response.trim());
                }
            }
            
            // Forward to Alice (length + data)
            alice_write.write_all(&len_bytes).await?;
            alice_write.write_all(&response_data).await?;
        }
        
        Ok(())
    }

    async fn launch_attacks(&self) {
        loop {
            // Wait for intercepted messages
            sleep(Duration::from_secs(3)).await;
            
            let messages = self.intercepted_messages.lock().unwrap().clone();
            
            if messages.is_empty() {
                println!("⏳ No messages intercepted yet. Waiting for traffic...");
                continue;
            }

            println!("\n🎯 LAUNCHING PADDING ORACLE ATTACKS!");
            println!("📊 Intercepted {} encrypted message(s)", messages.len());

            for (i, msg) in messages.iter().enumerate() {
                println!("\n🔍 Attacking message {} from {}", i + 1, msg.sender);
                println!("📋 Launching padding oracle attack...");
                
                // Launch the actual padding oracle attack
                let attack_result = self.perform_padding_oracle_attack(&msg.ciphertext, &msg.iv).await;
                
                match attack_result {
                    Ok(plaintext) => {
                        println!("✅ ATTACK SUCCESSFUL!");
                        println!("🔓 Decrypted message: '{}'", plaintext);
                    }
                    Err(e) => {
                        println!("❌ Attack failed: {}", e);
                    }
                }
            }
            
            // Clear processed messages
            self.intercepted_messages.lock().unwrap().clear();
        }
    }

    async fn perform_padding_oracle_attack(&self, ciphertext: &[u8], iv: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
        println!("   🔄 Launching real padding oracle attack against Bob...");
        println!("   📊 Ciphertext: {} bytes", ciphertext.len());
        println!("   📊 IV: {}", hex::encode(iv));
        
        // Use the actual eve binary to perform the attack
        let ciphertext_hex = hex::encode(ciphertext);
        let iv_hex = hex::encode(iv);
        
        let output = tokio::process::Command::new("cargo")
            .args(&[
                "run", "--bin", "eve", "--",
                "--ciphertext", &ciphertext_hex,
                "--iv", &iv_hex,
                "--bob-address", &self.bob_address
            ])
            .output()
            .await?;
        
        if output.status.success() {
            let result = String::from_utf8_lossy(&output.stdout);
            // Extract decrypted message from output - handle multiline messages
            if let Some(line) = result.lines().find(|l| l.contains("Decrypted message:")) {
                // Find the start and end of the quoted message (may span multiple lines)
                if let Some(start_pos) = line.find('\'') {
                    // Get everything after the first quote
                    let after_start = &line[start_pos + 1..];
                    
                    // Check if the message ends on the same line
                    if let Some(end_pos) = after_start.find('\'') {
                        // Single line message
                        return Ok(after_start[..end_pos].to_string());
                    } else {
                        // Multi-line message - collect all lines until we find the closing quote
                        let mut full_message = String::new();
                        full_message.push_str(after_start);
                        
                        let mut lines_iter = result.lines().skip_while(|l| !l.contains("Decrypted message:")).skip(1);
                        for next_line in lines_iter {
                            if let Some(end_pos) = next_line.find('\'') {
                                // Found the closing quote
                                if !full_message.is_empty() {
                                    full_message.push('\n');
                                }
                                full_message.push_str(&next_line[..end_pos]);
                                return Ok(full_message);
                            } else {
                                // Add this line to the message
                                if !full_message.is_empty() {
                                    full_message.push('\n');
                                }
                                full_message.push_str(next_line);
                            }
                        }
                        return Ok(full_message);
                    }
                }
            }
            Ok("ATTACK_COMPLETED".to_string())
        } else {
            Err("Attack failed".into())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    
    println!("🚀 Starting Eve's Network Sniffer and Attack Tool...");
    println!("=== EVE'S MITM AND PADDING ORACLE ATTACK ===");
    
    if args.verbose {
        println!("🕵️‍♀️ Eve positioning herself between Alice and Bob...");
        println!("🎯 Target: Intercept traffic and launch padding oracle attacks");
        println!("⚠️  WARNING: This demonstrates how network interception works!");
    }

    let sniffer = EveSniffer::new(args.alice_port, args.bob_address, args.verbose);
    sniffer.start().await?;
    
    Ok(())
}