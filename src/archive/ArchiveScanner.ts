
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";

import {
    lstat,
    readdir
} from "node:fs/promises";

import path from "node:path";
export interface ArchiveSource {
    id: string;
    storageDirectory: string;
}

export interface ArchiveScannedFile {
    relativePath: string;
    size: number;
    sha256: string;
    modifiedAt: string;
}

export interface ArchiveScannedDirectory {
    relativePath: string;
}

export interface ArchiveServerSnapshot {
    serverId: string;

    fileCount: number;
    totalBytes: number;

    directoryCount: number;

    files: ArchiveScannedFile[];
    directories: ArchiveScannedDirectory[];
}

export interface ArchiveScanFailure {
    serverId: string;
    reason: string;
}

export interface ArchiveScanSnapshot {
    generatedAt: string;

    totalServers: number;
    totalFiles: number;
    totalBytes: number;

    complete: boolean;

    servers: ArchiveServerSnapshot[];

    unavailableServers: ArchiveScanFailure[];
}

type FileSystemStats = Awaited<ReturnType<typeof lstat>>;

export class ArchiveScanner {

    public async scan(
        sources: ArchiveSource[]
    ): Promise<ArchiveScanSnapshot> {

        if (sources.length === 0) {
            throw new Error(
                "At least one archive source is required"
            );
        }

        // Идентификаторы должны быть уникальными
        // даже при сравнении без учёта регистра.
        const serverIds = new Set<string>();

        for (const source of sources) {

            this.validateSegment(
                source.id,
                "Server identifier"
            );

            if (!source.storageDirectory) {
                throw new Error(
                    `Storage directory is missing: ${source.id}`
                );
            }

            const normalizedId =
                source.id.normalize("NFC").toLowerCase();

            if (serverIds.has(normalizedId)) {
                throw new Error(
                    `Duplicate server identifier: ${source.id}`
                );
            }

            serverIds.add(normalizedId);
        }

        const servers: ArchiveServerSnapshot[] = [];

        const unavailableServers: ArchiveScanFailure[] = [];

        for (const source of sources) {

            try {

                const snapshot =
                    await this.scanServer(source);

                servers.push(snapshot);

                console.log(
                    `[ARCHIVE-SCANNER] ${source.id}: ` +
                    `${snapshot.fileCount} files, ` +
                    `${snapshot.totalBytes} bytes, ` +
                    `${snapshot.directoryCount} directories`
                );

            } catch (error) {

                const reason = error instanceof Error
                    ? error.message
                    : "Unknown archive scanning error";

                unavailableServers.push({
                    serverId: source.id,
                    reason
                });

                console.error(
                    `[ARCHIVE-SCANNER] ${source.id} failed: ${reason}`
                );
            }
        }

        const totalFiles = servers.reduce(
            (sum, server) => sum + server.fileCount,
            0
        );

        const totalBytes = servers.reduce(
            (sum, server) => sum + server.totalBytes,
            0
        );

        if (!Number.isSafeInteger(totalBytes)) {
            throw new Error(
                "Total archive size exceeds safe integer range"
            );
        }

        const complete =
            unavailableServers.length === 0 &&
            servers.length === sources.length;

        console.log(
            `[ARCHIVE-SCANNER] Completed: ` +
            `${servers.length}/${sources.length} servers, ` +
            `${totalFiles} files, ` +
            `${unavailableServers.length} unavailable`
        );

        return {
            generatedAt: new Date().toISOString(),

            totalServers: sources.length,
            totalFiles,
            totalBytes,

            complete,

            servers,
            unavailableServers
        };
    }

    private async scanServer(
        source: ArchiveSource
    ): Promise<ArchiveServerSnapshot> {

        const root = path.resolve(
            source.storageDirectory
        );

        const files: ArchiveScannedFile[] = [];

        const directories: ArchiveScannedDirectory[] = [];

        // Дополнительно защищаемся от совпадений
        // имён, которые могут столкнуться при распаковке
        // архива на Windows.
        const registeredPaths = new Set<string>();

        await this.walkDirectory(
            root,
            "",
            files,
            directories,
            registeredPaths
        );

        files.sort(
            (a, b) =>
                a.relativePath.localeCompare(b.relativePath)
        );

        directories.sort(
            (a, b) =>
                a.relativePath.localeCompare(b.relativePath)
        );

        const totalBytes = files.reduce(
            (sum, file) => sum + file.size,
            0
        );

        if (!Number.isSafeInteger(totalBytes)) {
            throw new Error(
                `Storage size exceeds safe integer range: ${source.id}`
            );
        }

        return {
            serverId: source.id,

            fileCount: files.length,
            totalBytes,

            directoryCount: directories.length,

            files,
            directories
        };
    }

    private async walkDirectory(
        absoluteDirectory: string,
        relativeDirectory: string,
        files: ArchiveScannedFile[],
        directories: ArchiveScannedDirectory[],
        registeredPaths: Set<string>
    ): Promise<void> {

        const initialStats = await lstat(
            absoluteDirectory
        );

        if (
            !initialStats.isDirectory() ||
            initialStats.isSymbolicLink()
        ) {
            throw new Error(
                `Not a regular directory: ${relativeDirectory || absoluteDirectory}`
            );
        }

        const entries = await readdir(
            absoluteDirectory,
            { withFileTypes: true }
        );

        entries.sort(
            (a, b) =>
                a.name.localeCompare(b.name)
        );

        for (const entry of entries) {

            this.validateSegment(
                entry.name,
                `Archive entry in ${relativeDirectory || "."}`
            );

            const relativePath = relativeDirectory
                ? `${relativeDirectory}/${entry.name}`
                : entry.name;

            const absolutePath = path.join(
                absoluteDirectory,
                entry.name
            );

            // Символические ссылки никогда не включаем
            // в резервный архив.
            if (entry.isSymbolicLink()) {
                throw new Error(
                    `Symbolic link is not allowed: ${relativePath}`
                );
            }

            this.registerPath(
                relativePath,
                registeredPaths
            );

            if (entry.isDirectory()) {

                directories.push({
                    relativePath
                });

                await this.walkDirectory(
                    absolutePath,
                    relativePath,
                    files,
                    directories,
                    registeredPaths
                );

                continue;
            }

            if (entry.isFile()) {

                const scannedFile =
                    await this.scanFile(
                        absolutePath,
                        relativePath
                    );

                files.push(scannedFile);

                continue;
            }

            // FIFO, сокеты, устройства и прочие
            // специальные объекты не архивируем.
            throw new Error(
                `Unsupported filesystem entry: ${relativePath}`
            );
        }

        // Проверяем, что состав каталога не изменился
        // во время обхода его содержимого.
        const currentStats = await lstat(
            absoluteDirectory
        );

        if (
            !currentStats.isDirectory() ||
            !this.sameFilesystemState(
                initialStats,
                currentStats
            )
        ) {
            throw new Error(
                `Directory changed during scanning: ${relativeDirectory || "."}`
            );
        }
    }

    private async scanFile(
        absolutePath: string,
        relativePath: string
    ): Promise<ArchiveScannedFile> {

        const initialStats = await lstat(absolutePath);

        if (
            !initialStats.isFile() ||
            initialStats.isSymbolicLink()
        ) {
            throw new Error(
                `Not a regular file: ${relativePath}`
            );
        }

        const hash = createHash("sha256");

        const stream = createReadStream(absolutePath);

        for await (const chunk of stream) {
            hash.update(chunk);
        }

        const currentStats = await lstat(absolutePath);

        // Сравниваем метаданные, полученные одним способом.
        // Это позволяет обнаружить замену или изменение файла.
        if (
            !currentStats.isFile() ||
            currentStats.isSymbolicLink() ||
            !this.sameFilesystemState(initialStats, currentStats)
        ) {
            throw new Error(
                `File changed during scanning: ${relativePath}`
            );
        }

        return {
            relativePath,

            size: currentStats.size,

            sha256: hash.digest("hex"),

            modifiedAt: currentStats.mtime.toISOString()
        };
    }

    private sameFilesystemState(
        initial: FileSystemStats,
        current: FileSystemStats
    ): boolean {

        return (
            initial.dev === current.dev &&
            initial.ino === current.ino &&
            initial.size === current.size &&
            initial.mtimeMs === current.mtimeMs &&
            initial.ctimeMs === current.ctimeMs
        );
    }

    private registerPath(
        relativePath: string,
        registeredPaths: Set<string>
    ): void {

        const normalizedPath = relativePath
            .normalize("NFC")
            .toLowerCase();

        if (registeredPaths.has(normalizedPath)) {
            throw new Error(
                `Duplicate or conflicting archive path: ${relativePath}`
            );
        }

        registeredPaths.add(normalizedPath);
    }

    private validateSegment(
        segment: string,
        context: string
    ): void {

        const invalidCharacters =
            /[<>:"\/\\|?*\u0000-\u001f]/u;

        const reservedWindowsName =
            /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i;

        if (
            !segment ||
            segment === "." ||
            segment === ".." ||
            invalidCharacters.test(segment) ||
            segment.endsWith(".") ||
            segment.endsWith(" ") ||
            reservedWindowsName.test(segment)
        ) {
            throw new Error(
                `Unsafe archive path segment in ${context}: ${segment}`
            );
        }
    }
}
