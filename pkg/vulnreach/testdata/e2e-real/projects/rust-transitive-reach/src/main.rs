fn main() {
    let client = reqwest::blocking::Client::builder().build().unwrap();
    let _ = client.get("https://example.com").send();
}
