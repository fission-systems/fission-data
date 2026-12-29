// SPDX-License-Identifier: Apache-2.0
//
// What `cargo xtask names-eval-rust` measures: a program that reaches many
// parts of the Rust standard library, so that a stripped build of it holds
// many of the functions that the names-only image of that library knows.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::ffi::{CString, OsString};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Condvar, Mutex, Once, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn collections(words: &[String]) -> String {
    let mut by_length: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    let mut heap = BinaryHeap::new();
    for word in words {
        by_length.entry(word.len()).or_default().insert(word);
        *counts.entry(word).or_insert(0) += 1;
        if seen.insert(word.as_str()) {
            queue.push_back(word.to_uppercase());
        }
        heap.push((word.len(), word.to_lowercase()));
    }
    let mut out = String::new();
    while let Some(word) = queue.pop_front() {
        out.push_str(&word);
    }
    while let Some((length, word)) = heap.pop() {
        let _ = write!(out, "{length:>4}:{word:<8}|");
    }
    let _ = write!(out, "{by_length:?}{}", counts.len());
    let mut sorted: Vec<&String> = words.iter().collect();
    sorted.sort();
    sorted.sort_unstable_by_key(|word| word.len());
    sorted.dedup();
    out.push_str(&format!("{sorted:#?}"));
    out
}

fn text(input: &str) -> String {
    let mut out = String::new();
    for part in input.split(|c: char| c.is_whitespace() || c == ',') {
        if let Ok(number) = part.trim().parse::<i64>() {
            let _ = write!(out, "{:x}{:o}{:b}", number, number, number);
        }
        if let Ok(number) = part.parse::<f64>() {
            let _ = write!(out, "{number:.3e}{}", number.sqrt());
        }
        if let Ok(address) = part.parse::<IpAddr>() {
            let _ = write!(out, "{address}{}", address.is_loopback());
        }
        if let Ok(address) = part.parse::<SocketAddr>() {
            let _ = write!(out, "{address:?}");
        }
        out.extend(part.chars().rev().flat_map(char::to_uppercase));
    }
    let wide: Vec<u16> = input.encode_utf16().collect();
    out.push_str(&String::from_utf16_lossy(&wide));
    out.push_str(&String::from_utf8_lossy(input.as_bytes()));
    out.push_str(&input.replace("a", "b").to_lowercase());
    if let Some(found) = input.find("needle") {
        out.push_str(&input[found..]);
    }
    let c = CString::new(input.replace('\0', "")).unwrap_or_default();
    let os = OsString::from(input);
    let _ = write!(out, "{c:?}{os:?}{}", '\u{1F600}'.escape_unicode());
    out
}

fn files(directory: &Path) -> io::Result<u64> {
    fs::create_dir_all(directory.join("nested/deeper"))?;
    let path = directory.join("nested/file.txt");
    {
        let mut writer = BufWriter::new(File::create(&path)?);
        for line in 0..100 {
            writeln!(writer, "line {line}")?;
        }
        writer.flush()?;
    }
    let mut file = OpenOptions::new().read(true).append(true).open(&path)?;
    file.write_all(b"tail\n")?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(3))?;
    let mut rest = String::new();
    file.read_to_string(&mut rest)?;
    let lines = BufReader::new(File::open(&path)?).lines().count() as u64;
    let copy = directory.join("copy.txt");
    fs::copy(&path, &copy)?;
    fs::rename(&copy, directory.join("moved.txt"))?;
    let mut total = lines + rest.len() as u64;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        total += metadata.len();
        println!(
            "{} {:?} {:?}",
            entry.path().display(),
            entry.file_name(),
            metadata.permissions()
        );
    }
    let canonical: PathBuf = fs::canonicalize(&path)?;
    for component in canonical.components() {
        print!("{component:?};");
    }
    println!("{:?} {:?}", canonical.extension(), canonical.file_stem());
    fs::remove_dir_all(directory)?;
    Ok(total)
}

fn threads() -> usize {
    static ONCE: Once = Once::new();
    static NAME: OnceLock<String> = OnceLock::new();
    let counter = Arc::new(AtomicUsize::new(0));
    let state = Arc::new((Mutex::new(0usize), Condvar::new()));
    let shared = Arc::new(RwLock::new(Vec::new()));
    let barrier = Arc::new(Barrier::new(4));
    let (sender, receiver) = mpsc::channel();
    let (bounded, drain) = mpsc::sync_channel(1);
    let handles: Vec<_> = (0..4)
        .map(|id| {
            let (counter, state, shared, barrier) = (
                counter.clone(),
                state.clone(),
                shared.clone(),
                barrier.clone(),
            );
            let sender = sender.clone();
            thread::Builder::new()
                .name(format!("worker-{id}"))
                .spawn(move || {
                    ONCE.call_once(|| println!("once"));
                    NAME.get_or_init(|| thread::current().name().unwrap_or("").to_owned());
                    barrier.wait();
                    counter.fetch_add(1, Ordering::SeqCst);
                    shared.write().unwrap().push(id);
                    let (lock, ready) = &*state;
                    *lock.lock().unwrap() += 1;
                    ready.notify_all();
                    sender.send(id).unwrap();
                    thread::park_timeout(Duration::from_millis(1));
                })
                .unwrap()
        })
        .collect();
    drop(sender);
    let (lock, ready) = &*state;
    let mut done = lock.lock().unwrap();
    while *done < 4 {
        done = ready
            .wait_timeout(done, Duration::from_millis(10))
            .unwrap()
            .0;
    }
    drop(done);
    for handle in handles {
        handle.thread().unpark();
        handle.join().unwrap();
    }
    thread::scope(|scope| {
        scope.spawn(|| bounded.send(shared.read().unwrap().len()).unwrap());
        println!("{}", drain.recv_timeout(Duration::from_secs(1)).unwrap());
    });
    counter.load(Ordering::SeqCst) + receiver.iter().sum::<usize>()
}

fn network() -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut stream, peer) = listener.accept()?;
        let mut buffer = [0; 16];
        let read = stream.read(&mut buffer)?;
        stream.write_all(&buffer[..read])?;
        println!("{peer}");
        Ok(())
    });
    let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    client.set_read_timeout(Some(Duration::from_secs(1)))?;
    client.set_nodelay(true)?;
    client.write_all(b"hello")?;
    let mut answer = Vec::new();
    client.read_to_end(&mut answer)?;
    server.join().unwrap()?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.send_to(b"x", socket.local_addr()?)?;
    let mut buffer = [0; 1];
    let (read, from) = socket.recv_from(&mut buffer)?;
    Ok(format!("{}{read}{from}", String::from_utf8_lossy(&answer)))
}

fn process() -> Result<String, Box<dyn Error>> {
    let output = Command::new("/bin/echo")
        .arg("child")
        .env("KEY", "value")
        .env_remove("HOME")
        .current_dir("/")
        .output()?;
    let status = Command::new("/bin/true").status()?;
    Ok(format!(
        "{}{status}{}",
        String::from_utf8(output.stdout)?,
        std::process::id()
    ))
}

#[derive(Debug)]
struct Failure(String);

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.0)
    }
}

impl Error for Failure {}

fn panics() -> Result<(), Box<dyn Error>> {
    let caught = std::panic::catch_unwind(|| {
        let values: Vec<u8> = Vec::new();
        values[std::env::args().count()]
    });
    println!("{}", caught.is_err());
    Err(Box::new(Failure(format!(
        "{:?}",
        std::backtrace::Backtrace::capture().status()
    ))))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut words: Vec<String> = std::env::args().collect();
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    words.extend(input.split_whitespace().map(str::to_owned));
    for (key, value) in std::env::vars_os() {
        words.push(format!("{}={}", key.to_string_lossy(), value.len()));
    }
    println!("{}", collections(&words));
    println!("{}", text(&input));
    let started = Instant::now();
    let directory = std::env::temp_dir().join(format!("fkb-{}", std::process::id()));
    println!("{}", files(&directory)?);
    println!("{}", threads());
    println!("{}", network()?);
    println!("{}", process()?);
    println!(
        "{:?} {:?}",
        started.elapsed(),
        SystemTime::now().duration_since(UNIX_EPOCH)?
    );
    println!("{:?}", std::env::current_exe()?);
    println!("{:?}", std::env::current_dir()?);
    println!("{}", thread::available_parallelism()?);
    if let Err(error) = panics() {
        eprintln!("{error}: {error:?}");
    }
    let mut out = io::stdout().lock();
    writeln!(out, "done")?;
    Ok(())
}
