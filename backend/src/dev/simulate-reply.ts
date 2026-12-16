// Dev only: simulate the recipient's DKIM-signed proof e-mail.
//
//   node dist/dev/simulate-reply.js --nonce <hex> [--from alice@dev.test] [--unsigned] [--tamper] [--times N]
import { parseArgs } from 'node:util';
import { sendReply } from './reply.js';

const { values } = parseArgs({
  options: {
    nonce: { type: 'string' },
    from: { type: 'string', default: 'alice@dev.test' },
    unsigned: { type: 'boolean', default: false },
    tamper: { type: 'boolean', default: false },
    times: { type: 'string', default: '1' },
    host: { type: 'string', default: '127.0.0.1' },
  },
});
if (!values.nonce) {
  console.error('usage: simulate-reply --nonce <hex> [--from alice@dev.test] [--unsigned] [--tamper] [--times N]');
  process.exit(2);
}

const res = await sendReply({
  nonce: values.nonce,
  from: values.from!,
  unsigned: values.unsigned,
  tamper: values.tamper,
  times: Number(values.times),
  host: values.host,
});
const tags = `${values.unsigned ? ' (unsigned)' : ''}${values.tamper ? ' (tampered)' : ''}`;
res.forEach((r, i) => console.log(`sent #${i + 1} from=${values.from} nonce=${values.nonce}${tags} → ${r}`));
