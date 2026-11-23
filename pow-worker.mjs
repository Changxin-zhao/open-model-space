import {parentPort, workerData} from 'node:worker_threads';
import {solve} from './challenge.mjs';

try {
  const counter = solve(Buffer.from(workerData.challenge), Buffer.from(workerData.pub), workerData.limit);
  parentPort.postMessage(counter === null ? {error:'PoW attempt budget exhausted'} : {counter:counter.toString()});
} catch (error) {
  parentPort.postMessage({error:`PoW worker failed: ${error.message}`});
}
