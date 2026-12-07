
import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import type { AccessEvent } from "./AccessMonitor";

export interface ThreatDetectorConfig {
    threshold: number;
    windowMs: number;
    logPath: string;
    maxTrackedAddresses?: number;
}

interface FailedAttempt {
    timestamp: number;
    serverId: string;
    deviceId: string | null;
}

interface AddressState {
    attempts: FailedAttempt[];
    alertRaised: boolean;
}

export interface ThreatEvent {
    timestamp: string;
    type: "repeated_unauthorized_access";
    sourceAddress: string;
    attempts: number;
    threshold: number;
    windowMs: number;
    serverIds: string[];
    lastDeviceId: string | null;
}

export class ThreatDetector {
    private readonly attemptsByAddress = new Map<
        string,
        AddressState
    >();

    private readonly maxTrackedAddresses: number;

    constructor(
        private readonly config: ThreatDetectorConfig,
        private readonly onThreatDetected?: (
            event: ThreatEvent
        ) => Promise<void>
    ) {
        if (
            !Number.isInteger(config.threshold) ||
            config.threshold < 1
        ) {
            throw new Error(
                "Threat threshold must be a positive integer"
            );
        }

        if (
            !Number.isFinite(config.windowMs) ||
            config.windowMs <= 0
        ) {
            throw new Error(
                "Threat detection window must be positive"
            );
        }

        if (!config.logPath) {
            throw new Error(
                "Threat event log path is required"
            );
        }

        this.maxTrackedAddresses =
            config.maxTrackedAddresses ?? 10000;

        if (
            !Number.isInteger(this.maxTrackedAddresses) ||
            this.maxTrackedAddresses < 1
        ) {
            throw new Error(
                "Maximum tracked addresses must be positive"
            );
        }
    }

    public async analyze(
        event: AccessEvent
    ): Promise<ThreatEvent | null> {

        // Успешная авторизация не является нарушением
        if (event.authorized || !event.remoteAddress) {
            return null;
        }

        const timestamp = Date.parse(event.timestamp);

        if (!Number.isFinite(timestamp)) {
            return null;
        }

        const address = this.normalizeAddress(
            event.remoteAddress
        );

        let state = this.attemptsByAddress.get(address);

        if (!state) {
            // Ограничиваем количество хранимых IP-адресов
            if (
                this.attemptsByAddress.size >=
                this.maxTrackedAddresses
            ) {
                const oldestAddress =
                    this.attemptsByAddress.keys().next().value;

                if (oldestAddress !== undefined) {
                    this.attemptsByAddress.delete(oldestAddress);
                }
            }

            state = {
                attempts: [],
                alertRaised: false
            };

            this.attemptsByAddress.set(address, state);
        }

        // Удаляем попытки, вышедшие за временное окно
        const cutoff = timestamp - this.config.windowMs;

        state.attempts = state.attempts.filter(
            attempt => attempt.timestamp >= cutoff
        );

        // При снижении количества попыток ниже порога
        // разрешаем зарегистрировать новое обнаружение
        if (
            state.attempts.length <
            this.config.threshold
        ) {
            state.alertRaised = false;
        }

        // Добавляем новую неудачную попытку
        state.attempts.push({
            timestamp,
            serverId: event.serverId,
            deviceId: event.deviceId
        });

        // Порог пока не достигнут
        if (
            state.attempts.length <
            this.config.threshold
        ) {
            return null;
        }

        // Уведомление для этого периода уже сформировано
        if (state.alertRaised) {
            return null;
        }

        const threatEvent: ThreatEvent = {
            timestamp: event.timestamp,
            type: "repeated_unauthorized_access",
            sourceAddress: address,
            attempts: state.attempts.length,
            threshold: this.config.threshold,
            windowMs: this.config.windowMs,
            serverIds: [
                ...new Set(
                    state.attempts.map(
                        attempt => attempt.serverId
                    )
                )
            ],
            lastDeviceId: event.deviceId
        };

        // Предотвращаем дублирование уведомлений
        // при одновременных запросах
        state.alertRaised = true;

        try {
            await mkdir(
                path.dirname(this.config.logPath),
                { recursive: true }
            );

            await appendFile(
                this.config.logPath,
                JSON.stringify(threatEvent) + "\n",
                "utf8"
            );

            console.warn(
                `[THREAT] Repeated unauthorized access: ${address}`
            );

            // Передаём обнаруженную угрозу контроллеру
            if (this.onThreatDetected) {
                await this.onThreatDetected(threatEvent);
            }

            return threatEvent;

            } catch (error) {
                state.alertRaised = false;
                throw error;
            }
    }

    private normalizeAddress(address: string): string {
        // Приводим IPv4-mapped IPv6 к обычному IPv4
        return address.replace(/^::ffff:/i, "");
    }
}
