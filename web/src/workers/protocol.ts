export type PowWorkerStartMessage = {
  type: 'start';
  jobId: number;
  challengeHex: string;
  work: string; // base-10 uint64 string (>= 2)
  workerIndex: number;
  threadCount: number;
};

export type PowWorkerStopMessage = {
  type: 'stop';
};

export type PowWorkerInMessage = PowWorkerStartMessage | PowWorkerStopMessage;

export type PowWorkerOutMessage =
  | {
      type: 'progress';
      jobId: number;
      workerIndex: number;
      hashes: number;
      challengeHex: string;
    }
  | {
      type: 'found';
      jobId: number;
      workerIndex: number;
      challengeHex: string;
      nonce: string; // base-10 uint64 string
      hashHex: string;
    }
  | {
      type: 'error';
      jobId: number;
      workerIndex: number;
      message: string;
    };
