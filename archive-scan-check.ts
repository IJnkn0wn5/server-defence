import { ArchiveScanner } from "./src/archive/ArchiveScanner";

async function main() {
    const scanner = new ArchiveScanner();

    const snapshot = await scanner.scan([
        {
            id: "server-1",
            storageDirectory: "./storage/server-1"
        },
        {
            id: "server-2",
            storageDirectory: "./storage/server-2"
        },
        {
            id: "server-3",
            storageDirectory: "./storage/server-3"
        }
    ]);

    console.log("\n===== ARCHIVE SCAN RESULT =====");

    console.log(JSON.stringify(snapshot, null, 2));
}

main().catch(error => {
    console.error("Archive scan failed:", error);
});