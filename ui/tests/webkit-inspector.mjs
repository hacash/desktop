const endpoint = process.argv[2];
const code = process.argv[3];
const socket = new WebSocket(endpoint);
const messages = new Map();
let id = 0;
let targetId;
function call(method, params) {
  const ref = ++id;
  return new Promise((resolve, reject) => {
    messages.set(ref, { resolve, reject });
    socket.send(JSON.stringify({ id: ++id, method: 'Target.sendMessageToTarget', params: { targetId, message: JSON.stringify({id: ref, method, params}) } }));
  });
}
socket.onmessage = ({ data }) => {
  let message = JSON.parse(data);
  if (message.method === 'Target.targetCreated' && message.params.targetInfo.type === 'page' && !targetId) {
    targetId = message.params.targetInfo.targetId;
    void evaluate();
    return;
  }
  if (message.method === 'Target.dispatchMessageFromTarget') message = JSON.parse(message.params.message);
  if (!messages.has(message.id)) return;
  const { resolve, reject } = messages.get(message.id);
  if (message.error) reject(message.error);
  else resolve(message.result);
};
socket.onerror = (error) => { console.error(error); process.exit(1); };
async function evaluate() {
  try {
    const result = await call('Runtime.evaluate', { expression: code, returnByValue: false });
    if (result.result.className === 'Promise') {
      console.log(JSON.stringify(await call('Runtime.awaitPromise', { promiseObjectId: result.result.objectId, returnByValue: true })));
    } else {
      console.log(JSON.stringify(result));
    }
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    socket.close();
  }
};
setTimeout(() => { console.error('Inspector timed out'); process.exit(1); }, 45000).unref();
