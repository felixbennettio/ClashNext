export const inspect: (profile: ArrayBuffer) => string;
export const trace: (profile: ArrayBuffer, host: string) => string;
export const start: (tunFd: number, profile: ArrayBuffer) => void;
export const snapshot: () => string;
export const stop: () => void;
