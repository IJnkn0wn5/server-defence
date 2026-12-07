import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { timingSafeEqual } from "node:crypto";

export interface TrustedDevice {
    id: string;
    token: string;
}

export interface AccessResult {
    authorized: boolean;
    reason: string;
}

export interface AccessEvent {
    timestamp: string;
    serverId: string;
    deviceId: string | null;
    remoteAddress: string | null;
    authorized: boolean;
    reason: string;
}

export class AccessMonitor {

    constructor(
        private readonly trustedDevices: TrustedDevice[],
        private readonly logPath: string
    ) {}

    // Проверка устройства
    public checkDevice(
        deviceId: string,
        token: string
    ): AccessResult {

        if (!deviceId || !token) {
            return {
                authorized: false,
                reason: "missing_credentials"
            };
        }

        const device = this.trustedDevices.find(
            item => item.id === deviceId
        );

        if (!device) {
            return {
                authorized: false,
                reason: "unknown_device"
            };
        }

        const expected = Buffer.from(device.token, "utf8");
        const received = Buffer.from(token, "utf8");

        const valid =
            expected.length === received.length &&
            timingSafeEqual(expected, received);

        if (!valid) {
            return {
                authorized: false,
                reason: "invalid_token"
            };
        }

        return {
            authorized: true,
            reason: "trusted_device"
        };
    }

    // Запись события в журнал
    public async recordAttempt(
        event: AccessEvent
    ): Promise<void> {

        await mkdir(path.dirname(this.logPath), {
            recursive: true
        });

        await appendFile(
            this.logPath,
            JSON.stringify(event) + "\n",
            "utf8"
        );
    }
}