import * as dgram from "dgram";

const udpSocket: dgram.Socket = dgram.createSocket("udp4");
udpSocket.bind(2053, "127.0.0.1");

const HEADER_SIZE = 12; // The DNS header is always 12 bytes long

function getResolverFromArgs():
  | {
      host: string;
      port: number;
    }
  | undefined {
  const argv = Bun.argv;
  let resolver: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--resolver") resolver = argv[i + 1];
    if (a.startsWith("--resolver=")) resolver = a.slice("--resolver=".length);
  }

  if (!resolver) {
    return;
  }

  return {
    host: resolver.split(":")[0],
    port: parseInt(resolver.split(":")[1]),
  };
}

type HeaderOptions = {
  id: number;
  questionCount: number;
  answerCount: number;
  opcode: number;
  recursionDesired: boolean;
  isResponse: boolean;
};

function buildHeader({
  questionCount,
  answerCount,
  id,
  opcode,
  recursionDesired,
  isResponse,
}: HeaderOptions): Uint8Array {
  const response = Buffer.alloc(HEADER_SIZE); // Allocate a buffer for the DNS response
  response.writeUInt16BE(id, 0); // Packet Identifier (ID)

  let flags = 0;
  flags |= (isResponse ? 1 : 0) << 15; // Set the QR bit to 1 for response, 0 for query
  flags |= opcode << 11; // Set the OPCODE
  flags |= 0 << 10; // Set the AA bit to 0 (not authoritative)
  flags |= 0 << 9; // Set the TC bit to 0 (not truncated)
  flags |= (recursionDesired ? 1 : 0) << 8; // Set the RD bit
  flags |= 0 << 7; // Set the RA bit to 0 (recursion not available)
  flags |= 0 << 4; // Set the Z bits to 0 (reserved)
  // The RCODE is determined by the OPCODE in this case, where an OPCODE of 0 corresponds
  // to an RCODE of 0 (No error), and any other OPCODE corresponds to an RCODE of 4 (Not Implemented).
  flags |= opcode === 0 ? 0 : 4; // Set the RCODE

  // Offset 2 is because the first 2 bytes are for the Packet Identifier (ID)
  response.writeUInt16BE(flags, 2); // Flags

  // Offset 4 is because the first 4 bytes are for the Packet Identifier (ID) and Flags
  response.writeUInt16BE(questionCount, 4); // Question Count

  // Offset 6 is because the first 6 bytes are for the Packet Identifier (ID), Flags, and Question Count
  response.writeUInt16BE(answerCount, 6); // Answer Count

  const authorityCount = 0; // Number of authority records
  // Offset 8 is because the first 8 bytes are for the Packet Identifier (ID), Flags, Question Count, and Answer Count
  response.writeUInt16BE(authorityCount, 8); // Authority Record Count

  const additionalCount = 0; // Number of additional records
  // Offset 10 is because the first 10 bytes are for the Packet Identifier (ID), Flags, Question Count, Answer Count, and Authority Record Count
  response.writeUInt16BE(additionalCount, 10); // Additional Record Count

  return new Uint8Array(response);
}

// Extract the QNAME wire-length starting at some offset.
// This works for both uncompressed names (ends at 0x00) and compressed names (ends at a 2-byte pointer 0xC0xx).
function getQNameWireLength(buf: Buffer, offset: number) {
  let i = offset;

  while (true) {
    const len = buf[i];

    // A zero-length label means "end of name".
    if (len === 0x00) {
      return i - offset + 1; // include the 0x00 byte
    }

    // If the top two bits are 11, this is a compression pointer, and it ends the name here (2 bytes total).
    if ((len & 0xc0) === 0xc0) {
      return i - offset + 2;
    }

    // Otherwise, this is a normal label length (00xxxxxx).
    i += 1 + len;
  }
}

function decodeQNameLabels(
  msg: Buffer,
  start: number,
): { labels: string[]; bytesConsumed: number } {
  const labels: string[] = [];
  let p = start;
  let bytesConsumed = 0;
  let jumped = false;
  const seen = new Set<number>();

  while (true) {
    if (seen.has(p)) throw new Error("Compression pointer loop");
    seen.add(p);

    const b = msg[p];

    if (b === 0x00) {
      if (!jumped) bytesConsumed += 1;
      break;
    }

    // pointer
    if ((b & 0xc0) === 0xc0) {
      const b2 = msg[p + 1];
      const ptr = ((b & 0x3f) << 8) | b2;
      if (!jumped) bytesConsumed += 2;
      p = ptr;
      jumped = true;
      continue;
    }

    // normal label
    const len = b;
    const labelBytes = msg.subarray(p + 1, p + 1 + len);
    labels.push(labelBytes.toString("ascii"));

    p += 1 + len;
    if (!jumped) bytesConsumed += 1 + len;
  }

  return { labels, bytesConsumed };
}

function encodeQNameUncompressed(labels: string[]): Uint8Array {
  // DNS label bytes are ASCII on the wire.
  const parts: Uint8Array[] = [];
  let total = 1; // final 0x00

  for (const s of labels) {
    const b = Buffer.from(s, "ascii");
    if (b.length > 63) throw new Error("Label too long");
    total += 1 + b.length;
    parts.push(Uint8Array.of(b.length), new Uint8Array(b));
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  out[off] = 0x00;
  return out;
}

// Build a 1-question upstream Question (QNAME+QTYPE+QCLASS) from the original message.
function buildUpstreamQuestion(msg: Buffer, qnameOffset: number): Uint8Array {
  const { labels, bytesConsumed } = decodeQNameLabels(msg, qnameOffset);

  const qtypeOffset = qnameOffset + bytesConsumed;
  const qtype = msg.readUInt16BE(qtypeOffset);
  const qclass = msg.readUInt16BE(qtypeOffset + 2);

  const qname = encodeQNameUncompressed(labels);

  const out = new Uint8Array(qname.length + 4);
  out.set(qname, 0);
  out[qname.length + 0] = (qtype >> 8) & 0xff;
  out[qname.length + 1] = qtype & 0xff;
  out[qname.length + 2] = (qclass >> 8) & 0xff;
  out[qname.length + 3] = qclass & 0xff;

  return out;
}

function extractQuestionMetadata(
  buf: Buffer,
  initialOffset: number,
  count: number,
) {
  const questions = [];
  let offset = initialOffset;
  for (let i = 0; i < count; i++) {
    const qNameLen = getQNameWireLength(buf, offset);
    const questionLen = qNameLen + 4; // QNAME length + QTYPE (2 bytes) + QCLASS (2 bytes)

    questions.push({
      length: questionLen,
      offset,
    });
    offset += questionLen;
  }
  return questions;
}

async function responseQuery(
  resolverHost: string,
  resolverPort: number,
  queryPacket: Uint8Array,
  expectedId: number,
  timeoutMs = 3000,
): Promise<Uint8Array> {
  console.log(
    `Querying upstream resolver ${resolverHost}:${resolverPort} with packet: ${queryPacket}`,
  );
  return await new Promise((resolve, reject) => {
    const sock = dgram.createSocket("udp4");
    const t = setTimeout(() => {
      sock.close();
      reject(new Error("Upstream DNS timeout"));
    }, timeoutMs);

    sock.on("message", (msg) => {
      clearTimeout(t);
      sock.close();

      const respId = parseHeader(msg).id;
      if (respId !== expectedId) {
        reject(new Error("Upstream DNS ID mismatch"));
        return;
      }
      resolve(new Uint8Array(msg));
    });

    sock.send(queryPacket, resolverPort, resolverHost);
  });
}

function skipQuestions(
  buf: Buffer,
  count: number,
  initialOffset = HEADER_SIZE,
): number {
  let offset = initialOffset;
  for (let i = 0; i < count; i++) {
    const qNameLen = getQNameWireLength(buf, offset);
    const questionLen = qNameLen + 4; // QNAME length + QTYPE (2 bytes) + QCLASS (2 bytes)
    offset += questionLen;
  }
  // Offset now points to the end of the Question section, which is where the Answer section starts.
  return offset;
}

function concatUint8Arrays(arrays: Uint8Array[]): Uint8Array {
  const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

function parseHeader(buf: Buffer) {
  const id = buf.readUInt16BE(0);
  // Flags are located at offset 2 in the DNS header, and are 2 bytes long.
  const flags = buf.readUInt16BE(2);
  // Question Count is located at offset 4 in the DNS header, and is 2 bytes long.
  const qdCount = buf.readUInt16BE(4);
  const anCount = buf.readUInt16BE(6);
  const nsCount = buf.readUInt16BE(8);
  const arCount = buf.readUInt16BE(10);

  return {
    id,
    flags,
    qdCount,
    anCount,
    nsCount,
    arCount,
  };
}

const resolver = getResolverFromArgs();
if (!resolver) {
  throw new Error(
    "No upstream resolver specified. Use --resolver <host:port> to specify one.",
  );
}

udpSocket.on("message", (data: Buffer, remoteAddr: dgram.RemoteInfo) => {
  try {
    console.log(`Received data from ${remoteAddr.address}:${remoteAddr.port}`);

    const {
      id: requestId,
      flags: requestFlags,
      qdCount: requestQdCount,
    } = parseHeader(data);

    const requestQuestionMetadata = extractQuestionMetadata(
      data,
      HEADER_SIZE,
      requestQdCount,
    );

    const requestHeader = buildHeader({
      id: requestId,
      questionCount: 1,
      answerCount: 0, // Responses to the client will be built after we query the upstream resolver, so we start with 0 answers here.
      // Shift the flags to the right by 11 bits so that the OPCODE is in the least significant 4 bits,
      // and then apply a bitwise AND with 0x0f (1111 = 16 = f) to extract just those 4 bits.
      opcode: (requestFlags >> 11) & 0x0f, // Extract the OPCODE from the incoming request,
      // The RD bit is the 8th bit (counting from the left, starting at 0),
      // so we can check if it's set by applying a bitwise AND with 0x0100 (which is 1 shifted left by 8 bits).
      // If the result is not zero, it means the RD bit is set.
      recursionDesired: (requestFlags & 0x0100) !== 0, // Extract the RD bit from the incoming request
      isResponse: false,
    });

    const allPromises = requestQuestionMetadata.map(({ offset }) =>
      responseQuery(
        resolver.host,
        resolver.port,
        concatUint8Arrays([requestHeader, buildUpstreamQuestion(data, offset)]),
        requestId,
      ).then((upstreamResponse) => {
        console.log(
          `Received response from upstream resolver ${resolver.host}:${resolver.port}: ${upstreamResponse}`,
        );

        return upstreamResponse;
      }),
    );

    Promise.all(allPromises)
      .then((upstreamResponses) => {
        const answerCount = upstreamResponses.reduce((sum, resp) => {
          return sum + parseHeader(Buffer.from(resp)).anCount;
        }, 0);

        const responseHeader = buildHeader({
          id: requestId,
          questionCount: requestQdCount,
          answerCount,
          // Shift the flags to the right by 11 bits so that the OPCODE is in the least significant 4 bits,
          // and then apply a bitwise AND with 0x0f (1111 = 16 = f) to extract just those 4 bits.
          opcode: (requestFlags >> 11) & 0x0f, // Extract the OPCODE from the incoming request,
          // The RD bit is the 8th bit (counting from the left, starting at 0),
          // so we can check if it's set by applying a bitwise AND with 0x0100 (which is 1 shifted left by 8 bits).
          // If the result is not zero, it means the RD bit is set.
          recursionDesired: (requestFlags & 0x0100) !== 0, // Extract the RD bit from the incoming request
          isResponse: true, // We are building a response header
        });

        const answers = upstreamResponses.map((upstreamResponse, i) => {
          const upstreamQdCount = parseHeader(
            Buffer.from(upstreamResponse),
          ).qdCount;
          const respBuf = Buffer.from(upstreamResponse);
          const answerOffset = skipQuestions(respBuf, upstreamQdCount);

          return upstreamResponse.subarray(answerOffset);
        });

        const response = concatUint8Arrays([
          responseHeader,
          // echo back original questions from the client
          new Uint8Array(
            data.subarray(
              HEADER_SIZE,
              HEADER_SIZE +
                requestQuestionMetadata.reduce((sum, q) => sum + q.length, 0),
            ),
          ),
          ...answers,
        ]);

        return response;
      })
      .then((response) => {
        udpSocket.send(response, remoteAddr.port, remoteAddr.address);
      })
      .catch((e) => {
        console.log(`Error processing query: ${e}`);
      });
  } catch (e) {
    console.log(`Error sending data: ${e}`);
  }
});
