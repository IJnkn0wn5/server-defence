import { randomUUID } from "node:crypto";
import path from "node:path";

import type { ServerNode } from "../server/ServerNode";

import type {
    FileInventorySnapshot,
    InventoryFile
} from "./FileInventoryManager";

export interface TransferNodeState {
    serverId: string;
    online: boolean;
    storageAccessible: boolean;
    compromised: boolean;
}

export interface PlannedTransferFile {
    fileName: string;
    expectedDestinationName: string;

    size: number;
    sha256: string;

    sourceServerId: string;
    destinationServerId: string;

    operation: "copy";

    destinationNameConflict: boolean;
    conflictStrategy: "generate_unique_name";
}

export interface TransferStage {
    order: number;

    sourceServerId: string;
    destinationServerId: string;

    fileCount: number;
    totalBytes: number;

    files: PlannedTransferFile[];
}

export interface ArchiveCandidate {
    file: InventoryFile;
    serverId: string;
}

export interface TransferPlan {
    // Версия 3 — динамическая маршрутизация.
    // Версия 2 оставлена в типе для совместимости
    // с ещё не обновлённым движком исполнения.
    version: 2 | 3;

    id: string;
    incidentId: string;
    createdAt: string;

    mode: "planning_only";
    status: "prepared";

    totalServers: number;
    totalFiles: number;
    totalTransferItems: number;
    totalBytes: number;
    totalTransferBytes: number;

    compromisedServerIds: string[];
    eligibleServerIds: string[];
    unavailableServerIds: string[];

    archiveRequired: boolean;

    stages: TransferStage[];

    archiveCandidates: ArchiveCandidate[];

    // Устаревшее поле для совместимости со старым движком.
    // Новая маршрутизация не использует конечный сервер.
    terminalServerId: string;

    notes: string[];
}

interface DestinationState {
    server: ServerNode;
    files: InventoryFile[];
    projectedBytes: number;
}

interface StageGroup {
    sourceServerId: string;
    destinationServerId: string;
    files: PlannedTransferFile[];
}

interface AllocatedName {
    name: string;
    conflict: boolean;
}

export class TransferPlanner {

    public createPlan(
        incidentId: string,
        inventory: FileInventorySnapshot,
        servers: ServerNode[],
        compromisedServerIds: string[],
        nodeStates: TransferNodeState[]
    ): TransferPlan {

        if (!incidentId) {
            throw new Error("Incident ID is required");
        }

        if (servers.length < 3) {
            throw new Error(
                "At least 3 servers are required"
            );
        }

        const serverIds = servers.map(
            server => server.id
        );

        const configuredIds = new Set(serverIds);

        if (configuredIds.size !== servers.length) {
            throw new Error(
                "Duplicate server identifiers detected"
            );
        }

        if (inventory.totalServers !== servers.length) {
            throw new Error(
                "Inventory does not match configured server count"
            );
        }

        // Проверяем список скомпрометированных серверов.
        const compromisedIds = Array.from(
            new Set(compromisedServerIds)
        );

        if (compromisedIds.length === 0) {
            throw new Error(
                "No compromised servers specified"
            );
        }

        for (const serverId of compromisedIds) {
            if (!configuredIds.has(serverId)) {
                throw new Error(
                    `Unknown compromised server: ${serverId}`
                );
            }
        }

        // Создаём индекс исходного порядка серверов.
        // Он используется только для стабильного разрешения равенства
        // при выборе получателя, а не для маршрутизации.
        const serverOrder = new Map(
            servers.map(
                (server, index) => [server.id, index]
            )
        );

        // Проверяем состояния серверов.
        const nodeStateMap = new Map(
            nodeStates.map(
                state => [state.serverId, state]
            )
        );

        if (
            nodeStateMap.size !== servers.length ||
            nodeStates.some(
                state => !configuredIds.has(state.serverId)
            )
        ) {
            throw new Error(
                "Server states do not match configured infrastructure"
            );
        }

        for (const server of servers) {
            if (!nodeStateMap.has(server.id)) {
                throw new Error(
                    `Missing server state: ${server.id}`
                );
            }
        }

        // Индексируем успешно собранную инвентаризацию.
        // Недоступные серверы отсутствуют в inventory.servers,
        // но представлены в inventory.unavailableServers.
        const inventoryMap = new Map(
            inventory.servers.map(
                server => [server.serverId, server]
            )
        );

        if (inventoryMap.size !== inventory.servers.length) {
            throw new Error(
                "Duplicate server inventory entries detected"
            );
        }

        for (const serverInventory of inventory.servers) {

            if (!configuredIds.has(serverInventory.serverId)) {
                throw new Error(
                    `Inventory contains unknown server: ${serverInventory.serverId}`
                );
            }

            if (
                serverInventory.fileCount !==
                serverInventory.files.length
            ) {
                throw new Error(
                    `Invalid file count in inventory: ${serverInventory.serverId}`
                );
            }

            const calculatedBytes =
                serverInventory.files.reduce(
                    (sum, file) => sum + file.size,
                    0
                );

            if (calculatedBytes !== serverInventory.totalBytes) {
                throw new Error(
                    `Invalid inventory size: ${serverInventory.serverId}`
                );
            }

            const names = new Set<string>();

            for (const file of serverInventory.files) {

                if (
                    !file.name ||
                    !Number.isFinite(file.size) ||
                    file.size < 0 ||
                    !/^[a-f0-9]{64}$/i.test(file.sha256)
                ) {
                    throw new Error(
                        `Invalid file metadata: ${serverInventory.serverId}/${file.name}`
                    );
                }

                if (names.has(file.name)) {
                    throw new Error(
                        `Duplicate file name in inventory: ${serverInventory.serverId}/${file.name}`
                    );
                }

                names.add(file.name);
            }
        }

        const compromisedSet = new Set(
            compromisedIds
        );

        // Каждый скомпрометированный сервер должен оставаться
        // доступным хотя бы для чтения своих файлов.
        for (const serverId of compromisedIds) {

            const state = nodeStateMap.get(serverId);
            const serverInventory = inventoryMap.get(serverId);

            if (
                !state ||
                !state.storageAccessible ||
                !serverInventory
            ) {
                throw new Error(
                    `Compromised source is unavailable: ${serverId}`
                );
            }
        }

        // Формируем пул безопасных получателей.
        const destinations: DestinationState[] = [];

        for (const server of servers) {

            const state = nodeStateMap.get(server.id)!;

            if (
                state.compromised ||
                compromisedSet.has(server.id) ||
                !state.online ||
                !state.storageAccessible
            ) {
                continue;
            }

            const serverInventory = inventoryMap.get(server.id);

            // Даже если предварительная проверка прошла,
            // без полной инвентаризации получатель не подходит.
            if (!serverInventory) {
                continue;
            }

            destinations.push({
                server,
                files: serverInventory.files.map(
                    file => ({ ...file })
                ),
                projectedBytes: serverInventory.totalBytes
            });
        }

        const unavailableServerIds = Array.from(
            new Set(
                inventory.unavailableServers.map(
                    item => item.serverId
                )
            )
        ).sort();

        const archiveCandidates: ArchiveCandidate[] =
            inventory.servers.flatMap(
                serverInventory =>
                    serverInventory.files.map(file => ({
                        serverId: serverInventory.serverId,
                        file: { ...file }
                    }))
            );

        const totalFiles = inventory.totalFiles;
        const totalBytes = inventory.totalBytes;

        // Особый случай: вся сеть подтверждённо скомпрометирована.
        // Передача на безопасный узел невозможна.
        // В дальнейшем здесь будет подключена архивация.
        const allServersCompromised =
            compromisedSet.size === servers.length;

        if (allServersCompromised) {

            return {
                version: 3,

                id: randomUUID(),
                incidentId,
                createdAt: new Date().toISOString(),

                mode: "planning_only",
                status: "prepared",

                totalServers: inventory.totalServers,
                totalFiles,
                totalTransferItems: 0,
                totalBytes,
                totalTransferBytes: 0,

                compromisedServerIds: compromisedIds,

                eligibleServerIds: [],

                unavailableServerIds,

                archiveRequired: true,

                stages: [],

                archiveCandidates,

                terminalServerId:
                    servers[servers.length - 1].id,

                notes: [
                    "All configured servers are confirmed compromised.",
                    "No safe destination exists.",
                    "No file transfer is planned.",
                    "Archive creation will be handled by the separate archive module."
                ]
            };
        }

        if (destinations.length === 0) {
            throw new Error(
                "No safe destination servers are available"
            );
        }

        // Индексируем рабочее состояние файлов безопасных серверов.
        // В него будут добавляться прогнозируемые копии.
        const destinationById = new Map(
            destinations.map(
                destination => [
                    destination.server.id,
                    destination
                ]
            )
        );

        // Группируем передачи по паре источник -> получатель.
        const stageGroups = new Map<string, StageGroup>();

        let totalTransferItems = 0;
        let totalTransferBytes = 0;

        // Обрабатываем скомпрометированные источники
        // в порядке конфигурации, а не в порядке истории инцидентов.
        const compromisedSources = servers.filter(
            server => compromisedSet.has(server.id)
        );

        for (const source of compromisedSources) {

            const sourceInventory =
                inventoryMap.get(source.id)!;

            const sourceFiles = [...sourceInventory.files].sort(
                (a, b) => a.name.localeCompare(b.name)
            );

            for (const file of sourceFiles) {

                // Проверяем, не существует ли уже идентичная копия
                // на любом безопасном сервере.
                const alreadyProtected = destinations.some(
                    destination =>
                        destination.files.some(
                            existing =>
                                existing.name === file.name &&
                                existing.size === file.size &&
                                existing.sha256 === file.sha256
                        )
                );

                if (alreadyProtected) {
                    continue;
                }

                // Выбираем получателя по прогнозируемому объёму данных,
                // затем по количеству файлов, затем по порядку конфигурации.
                const orderedDestinations = [...destinations].sort(
                    (a, b) => {

                        const byteDifference =
                            a.projectedBytes - b.projectedBytes;

                        if (byteDifference !== 0) {
                            return byteDifference;
                        }

                        const fileDifference =
                            a.files.length - b.files.length;

                        if (fileDifference !== 0) {
                            return fileDifference;
                        }

                        return (
                            serverOrder.get(a.server.id)! -
                            serverOrder.get(b.server.id)!
                        );
                    }
                );

                const destination = orderedDestinations[0];

                const allocated = this.allocateName(
                    file.name,
                    destination.files
                );

                const plannedFile: PlannedTransferFile = {
                    fileName: file.name,

                    expectedDestinationName:
                        allocated.name,

                    size: file.size,
                    sha256: file.sha256,

                    sourceServerId: source.id,
                    destinationServerId:
                        destination.server.id,

                    operation: "copy",

                    destinationNameConflict:
                        allocated.conflict,

                    conflictStrategy: "generate_unique_name"
                };

                const stageKey =
                    `${source.id}\u0000${destination.server.id}`;

                let group = stageGroups.get(stageKey);

                if (!group) {

                    group = {
                        sourceServerId: source.id,
                        destinationServerId:
                            destination.server.id,
                        files: []
                    };

                    stageGroups.set(stageKey, group);
                }

                group.files.push(plannedFile);

                // Моделируем появление будущей копии на получателе.
                // Следующие источники уже увидят эту копию
                // и не создадут ненужную повторную передачу.
                destination.files.push({
                    ...file,
                    name: allocated.name
                });

                destination.projectedBytes += file.size;

                totalTransferItems++;
                totalTransferBytes += file.size;
            }
        }

        const stages: TransferStage[] = [];

        let order = 1;

        for (const group of stageGroups.values()) {

            const files = [...group.files].sort(
                (a, b) =>
                    a.fileName.localeCompare(b.fileName)
            );

            const stageBytes = files.reduce(
                (sum, file) => sum + file.size,
                0
            );

            stages.push({
                order,

                sourceServerId: group.sourceServerId,
                destinationServerId:
                    group.destinationServerId,

                fileCount: files.length,
                totalBytes: stageBytes,

                files
            });

            order++;
        }

        const eligibleServerIds = destinations
            .map(destination => destination.server.id);

        return {
            version: 3,

            id: randomUUID(),
            incidentId,
            createdAt: new Date().toISOString(),

            mode: "planning_only",
            status: "prepared",

            totalServers: inventory.totalServers,
            totalFiles,
            totalTransferItems,
            totalBytes,
            totalTransferBytes,

            compromisedServerIds: compromisedIds,

            eligibleServerIds,

            unavailableServerIds,

            archiveRequired: false,

            stages,

            archiveCandidates,

            // Старое поле оставлено исключительно для совместимости.
            terminalServerId:
                servers[servers.length - 1].id,

            notes: [
                "Transfer routes are selected dynamically.",
                "Compromised servers may act as sources but never as destinations.",
                "Only online servers with accessible storage are eligible destinations.",
                "Servers with incomplete inventory are excluded from destination selection.",
                "Existing identical files on safe servers are not copied again.",
                "Destination conflicts are resolved by generating unique file names.",
                "Files are distributed using projected destination storage size.",
                "Source files are never deleted.",
                "Unavailable servers are recorded separately.",
                "Archive candidates include all files from successfully inventoried servers."
            ]
        };
    }

    private allocateName(
        originalName: string,
        existingFiles: InventoryFile[]
    ): AllocatedName {

        const existingNames = new Set(
            existingFiles.map(file => file.name)
        );

        if (!existingNames.has(originalName)) {
            return {
                name: originalName,
                conflict: false
            };
        }

        const extension = path.extname(originalName);

        const baseName = extension
            ? originalName.slice(0, -extension.length)
            : originalName;

        for (let index = 1; index < 10000; index++) {

            const candidate =
                `${baseName} (${index})${extension}`;

            if (!existingNames.has(candidate)) {
                return {
                    name: candidate,
                    conflict: true
                };
            }
        }

        throw new Error(
            `Unable to generate a unique name for ${originalName}`
        );
    }
}