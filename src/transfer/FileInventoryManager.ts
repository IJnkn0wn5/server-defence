import { createReadStream } from "node:fs";
import { readdir, lstat } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";

import type { ServerNode } from "../server/ServerNode";

export interface InventoryFile {
    name: string;
    size: number;
    sha256: string;
    modifiedAt: string;
}

export interface ServerFileInventory {
    serverId: string;
    fileCount: number;
    totalBytes: number;
    files: InventoryFile[];
}

export interface InventoryFailure {
    serverId: string;
    reason: string;
}

export interface FileInventorySnapshot {
    generatedAt: string;

    // Количество серверов, которые передали на проверку.
    totalServers: number;

    // Количество файлов только в успешно проверенных хранилищах.
    totalFiles: number;
    totalBytes: number;

    // false означает, что хотя бы одно хранилище не удалось проверить полностью.
    complete: boolean;

    // Здесь находятся только полностью проверенные серверы.
    servers: ServerFileInventory[];

    // Здесь перечислены серверы, которые не удалось проверить.
    unavailableServers: InventoryFailure[];
}

export class FileInventoryManager {

    public async collect(
        servers: ServerNode[]
    ): Promise<FileInventorySnapshot> {

        const serverInventories: ServerFileInventory[] = [];
        const unavailableServers: InventoryFailure[] = [];

        for (const server of servers) {

            try {
                const entries = await readdir(
                    server.storageDirectory,
                    { withFileTypes: true }
                );

                const files: InventoryFile[] = [];

                const regularFiles = entries
                    .filter(entry => entry.isFile())
                    .sort((a, b) => a.name.localeCompare(b.name));

                for (const entry of regularFiles) {

                    const filePath = path.join(
                        server.storageDirectory,
                        entry.name
                    );

                    const initialStats = await lstat(filePath);

                    if (
                        !initialStats.isFile() ||
                        initialStats.isSymbolicLink()
                    ) {
                        throw new Error(
                            `File is no longer a regular file: ${entry.name}`
                        );
                    }

                    const sha256 = await this.calculateHash(
                        filePath
                    );

                    const currentStats = await lstat(filePath);

                    // Проверяем, что файл не был заменён или изменён
                    // во время вычисления контрольной суммы.
                    const fileChanged =
                        initialStats.dev !== currentStats.dev ||
                        initialStats.ino !== currentStats.ino ||
                        initialStats.size !== currentStats.size ||
                        initialStats.mtimeMs !== currentStats.mtimeMs ||
                        initialStats.ctimeMs !== currentStats.ctimeMs;

                    if (
                        fileChanged ||
                        !currentStats.isFile() ||
                        currentStats.isSymbolicLink()
                    ) {
                        throw new Error(
                            `File changed during inventory: ${entry.name}`
                        );
                    }

                    files.push({
                        name: entry.name,
                        size: currentStats.size,
                        sha256,
                        modifiedAt: currentStats.mtime.toISOString()
                    });
                }

                const totalBytes = files.reduce(
                    (sum, file) => sum + file.size,
                    0
                );

                // Добавляем сервер только после полной проверки
                // всех его обычных файлов.
                serverInventories.push({
                    serverId: server.id,
                    fileCount: files.length,
                    totalBytes,
                    files
                });

                console.log(
                    `[INVENTORY] ${server.id}: ` +
                    `${files.length} files, ${totalBytes} bytes`
                );

            } catch (error) {

                const reason = error instanceof Error
                    ? error.message
                    : "Unknown inventory error";

                unavailableServers.push({
                    serverId: server.id,
                    reason
                });

                console.warn(
                    `[INVENTORY] ${server.id} unavailable: ${reason}`
                );
            }
        }

        const totalFiles = serverInventories.reduce(
            (sum, server) => sum + server.fileCount,
            0
        );

        const totalBytes = serverInventories.reduce(
            (sum, server) => sum + server.totalBytes,
            0
        );

        const complete = unavailableServers.length === 0;

        console.log(
            `[INVENTORY] Completed: ` +
            `${serverInventories.length}/${servers.length} servers, ` +
            `${unavailableServers.length} unavailable`
        );

        return {
            generatedAt: new Date().toISOString(),

            totalServers: servers.length,
            totalFiles,
            totalBytes,

            complete,

            servers: serverInventories,
            unavailableServers
        };
    }

    // Потоковое вычисление SHA-256.
    // Файл не загружается целиком в оперативную память.
    private async calculateHash(
        filePath: string
    ): Promise<string> {

        const hash = createHash("sha256");
        const stream = createReadStream(filePath);

        for await (const chunk of stream) {
            hash.update(chunk);
        }

        return hash.digest("hex");
    }
}