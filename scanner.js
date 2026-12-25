const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const VIRUS_SIGNATURES = {
  e10adc3949ba59abbe56e057f20f883e: "Trojan.TestExample",
  "098f6bcd4621d373cade4e832627b4f6": "Worm.Demo",
};

const QUARANTINE_DIR = path.join(__dirname, "quarantine");
const LOG_FILE = path.join(__dirname, "quarantine_log.txt");

function getFileHash(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("md5");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

function getFiles(dir) {
  let results = [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    // не сканируем сам карантин, чтобы не зациклиться
    if (path.resolve(dir, entry.name) === QUARANTINE_DIR) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results = results.concat(getFiles(fullPath));
    } else {
      results.push(fullPath);
    }
  }
  return results;
}

function toQuarantine(filePath, threatName) {
  if (!fs.existsSync(QUARANTINE_DIR)) {
    fs.mkdirSync(QUARANTINE_DIR, { recursive: true });
  }

  // если файл с таким именем уже в карантине — добавляем счётчик
  const base = path.basename(filePath);
  let target = path.join(QUARANTINE_DIR, base + ".quarantine");
  let i = 1;
  while (fs.existsSync(target)) {
    target = path.join(QUARANTINE_DIR, `${base}.quarantine.${i}`);
    i++;
  }

  fs.renameSync(filePath, target);

  const logLine = `[${new Date().toISOString()}] ${filePath} -> ${target} | ${threatName}\n`;
  fs.appendFileSync(LOG_FILE, logLine);
  console.log(`[ quarantine ] Файл перемещён: ${target}`);
}

async function scanFolder(folder) {
  let threats = 0;
  let files;
  try {
    files = getFiles(folder);
  } catch (e) {
    console.log(`Не удалось открыть папку: ${e.message}`);
    return;
  }

  for (const filePath of files) {
    try {
      const hash = await getFileHash(filePath);
      const threat = VIRUS_SIGNATURES[hash];
      if (threat) {
        console.log(`[!] УГРОЗА: ${filePath} — ${threat}`);
        toQuarantine(filePath, threat);
        threats++;
      } else {
        console.log(`[OK] ${filePath}`);
      }
    } catch {
      // нет доступа к файлу — пропускаем
    }
  }

  console.log(`\nПроверка завершена. Найдено угроз: ${threats}`);
  if (threats > 0) {
    console.log(`Карантин: ${QUARANTINE_DIR}`);
    console.log(`Лог: ${LOG_FILE}`);
  }
}

scanFolder("C:\"); // укажите свою папку
