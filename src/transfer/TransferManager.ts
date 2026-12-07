import { lstat, readFile } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";

import type {
    ServerNode,
    ServerLink
} from "../server/ServerNode";

import { INTERNAL_API_TOKEN } from "../security/internalToken";

const MAX_FILE_SIZE = 10 * 1024 * 1024;

export interface TransferFileReceipt {
    sourceServerId: string;
    destinationServerId: string;

    sourceFileName: string;
    destinationFileName: string;

    bytes: number;
    sha256: string;
}

interface ReceivedFileResponse {
    status: string;
    serverId: string;
    fileName: string;
    bytes: number;
    sha256: string;
}

export class TransferManager {

    // Старый метод оставлен для совместимости.
    public async transferFiles(
        source: ServerNode,
        requestedFileNames: string[]
    ): Promise<void> {

        await this.transferFilesWithResults(
            source,
            requestedFileNames
        );
    }

    // Старая передача файлов следующему серверу.
    public async transferFilesWithResults(
        source: ServerNode,
        requestedFileNames: string[]
    ): Promise<TransferFileReceipt[]> {

        const nextServer = source.getNextServer();

        if (!nextServer) {
            throw new Error(
                `${source.id} is the last server in the chain`
            );
        }

        const receipts: TransferFileReceipt[] = [];

        for (const fileName of requestedFileNames) {

            const receipt = await this.sendFile(
                source,
                nextServer,
                fileName
            );

            receipts.push(receipt);
        }

        return receipts;
    }

    // Старый метод одиночной передачи.
    public async transferFile(
        source: ServerNode,
        fileName: string
    ): Promise<TransferFileReceipt> {

        const nextServer = source.getNextServer();

        if (!nextServer) {
            throw new Error(
                `${source.id} is the last server in the chain`
            );
        }

        return this.sendFile(
            source,
            nextServer,
            fileName
        );
    }

    // НОВЫЙ МЕТОД:
    // передаёт файл напрямую на любой выбранный сервер.
    public async transferFileTo(
        source: ServerNode,
        destination: ServerNode,
        fileName: string
    ): Promise<TransferFileReceipt> {

        if (source.id === destination.id) {
            throw new Error(
                "Source and destination cannot be the same server"
            );
        }

        if (!source.isRunning()) {
            throw new Error(
                `Source server is offline: ${source.id}`
            );
        }

        if (!destination.isRunning()) {
            throw new Error(
                `Destination server is offline: ${destination.id}`
            );
        }

        const destinationLink: ServerLink = {
            id: destination.id,
            url: `http://127.0.0.1:${destination.port}`
        };

        console.log(
            `\n[TRANSFER] Direct route: ${source.id} -> ${destination.id}`
        );

        return this.sendFile(
            source,
            destinationLink,
            fileName
        );
    }

    private async sendFile(
        source: ServerNode,
        destination: ServerLink,
        fileName: string
    ): Promise<TransferFileReceipt> {

        this.validateFileName(fileName);

        if (!source.isRunning()) {
            throw new Error(
                `Source server is offline: ${source.id}`
            );
        }

        const sourceDirectory = path.resolve(
            source.storageDirectory
        );

        const filePath = path.resolve(
            sourceDirectory,
            fileName
        );

        if (path.dirname(filePath) !== sourceDirectory) {
            throw new Error(
                "Invalid source file path"
            );
        }

        const initialStats = await lstat(filePath);

        if (
            !initialStats.isFile() ||
            initialStats.isSymbolicLink()
        ) {
            throw new Error(
                `Source is not a regular file: ${fileName}`
            );
        }

        if (initialStats.size > MAX_FILE_SIZE) {
            throw new Error(
                `File exceeds the 10 MB transfer limit: ${fileName}`
            );
        }

        const fileData = await readFile(filePath);

        const currentStats = await lstat(filePath);

        const fileChanged =
            initialStats.dev !== currentStats.dev ||
            initialStats.ino !== currentStats.ino ||
            initialStats.size !== currentStats.size ||
            initialStats.mtimeMs !== currentStats.mtimeMs ||
            initialStats.ctimeMs !== currentStats.ctimeMs;

        if (
            fileChanged ||
            !currentStats.isFile() ||
            currentStats.isSymbolicLink() ||
            fileData.length !== currentStats.size
        ) {
            throw new Error(
                `Source file changed during transfer: ${fileName}`
            );
        }

        const checksum = createHash("sha256")
            .update(fileData)
            .digest("hex");

        const response = await fetch(
            `${destination.url}/internal/files`,
            {
                method: "POST",

                headers: {
                    "content-type": "application/octet-stream",

                    "x-internal-token": INTERNAL_API_TOKEN,

                    "x-source-server-id": source.id,

                    "x-file-name": encodeURIComponent(fileName),

                    "x-file-sha256": checksum
                },

                body: fileData
            }
        );

        if (!response.ok) {

            const errorText = await response.text();

            throw new Error(
                `Failed to transfer ${fileName} ` +
                `from ${source.id} to ${destination.id}: ` +
                `${response.status} ${errorText}`
            );
        }

        let result: ReceivedFileResponse;

        try {
            result = await response.json() as ReceivedFileResponse;

        } catch {
            throw new Error(
                `Invalid receiving server response for ${fileName}`
            );
        }

        if (result.serverId !== destination.id) {
            throw new Error(
                `Unexpected receiving server for ${fileName}`
            );
        }

        if (result.status !== "saved") {
            throw new Error(
                `Receiving server did not confirm file saving: ${fileName}`
            );
        }

        if (result.sha256 !== checksum) {
            throw new Error(
                `Integrity verification failed: ${fileName}`
            );
        }

        if (result.bytes !== fileData.length) {
            throw new Error(
                `File size verification failed: ${fileName}`
            );
        }

        if (!result.fileName) {
            throw new Error(
                `Receiving server did not return a file name: ${fileName}`
            );
        }

        console.log(
            `[TRANSFER] ${source.id}/${fileName} -> ` +
            `${destination.id}/${result.fileName}`
        );

        console.log(
            `[HASH] SHA-256 verified: ${checksum}`
        );

        return {
            sourceServerId: source.id,
            destinationServerId: destination.id,

            sourceFileName: fileName,
            destinationFileName: result.fileName,

            bytes: result.bytes,
            sha256: result.sha256
        };
    }

    private validateFileName(fileName: string): void {

        if (
            !fileName ||
            !fileName.trim() ||
            fileName !== fileName.trim() ||
            fileName === "." ||
            fileName === ".." ||
            fileName.includes("/") ||
            fileName.includes("\\") ||
            fileName.includes("\0") ||
            /[\u0000-\u001f]/.test(fileName)
        ) {
            throw new Error(
                `Invalid file name: ${fileName}`
            );
        }
    }
}