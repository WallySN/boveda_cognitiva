mod crypto;

use crypto::MasterKey;

fn main() {
    println!("Iniciando Bóveda Cognitiva...");
    let dummy_key = MasterKey::new([0xAA; 32]);
    println!("MasterKey instanciada con seguridad. Tamaño en memoria: {} bytes", std::mem::size_of_val(&dummy_key));
    // Al finalizar main, dummy_key se destruye y sanitiza automáticamente
}