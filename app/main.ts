import * as dgram from "dgram";

const udpSocket: dgram.Socket = dgram.createSocket("udp4");
udpSocket.bind(2053, "127.0.0.1");

type HeaderOptions = {
  questionCount?: number;
};

function buildHeader({ questionCount = 0 }: HeaderOptions = {}): Buffer {
  const response = Buffer.alloc(12); // Allocate a buffer for the DNS response
  response.writeUInt16BE(1234, 0); // Packet Identifier (ID)

  let flags = 0;
  flags |= 1 << 15; // Set the QR bit to indicate a response
  flags |= 0 << 11; // Set the OPCODE to 0 (standard query)
  flags |= 0 << 10; // Set the AA bit to 0 (not authoritative)
  flags |= 0 << 9; // Set the TC bit to 0 (not truncated)
  flags |= 0 << 8; // Set the RD bit to 0 (recursion not desired)
  flags |= 0 << 7; // Set the RA bit to 0 (recursion not available)
  flags |= 0 << 4; // Set the Z bits to 0 (reserved)
  flags |= 0; // Set the RCODE to 0 (no error)

  // Offset 2 is because the first 2 bytes are for the Packet Identifier (ID)
  response.writeUInt16BE(flags, 2); // Flags

  // Offset 4 is because the first 4 bytes are for the Packet Identifier (ID) and Flags
  response.writeUInt16BE(questionCount, 4); // Question Count

  const answerCount = 0; // Number of answers
  // Offset 6 is because the first 6 bytes are for the Packet Identifier (ID), Flags, and Question Count
  response.writeUInt16BE(answerCount, 6); // Answer Count

  const authorityCount = 0; // Number of authority records
  // Offset 8 is because the first 8 bytes are for the Packet Identifier (ID), Flags, Question Count, and Answer Count
  response.writeUInt16BE(authorityCount, 8); // Authority Record Count

  const additionalCount = 0; // Number of additional records
  // Offset 10 is because the first 10 bytes are for the Packet Identifier (ID), Flags, Question Count, Answer Count, and Authority Record Count
  response.writeUInt16BE(additionalCount, 10); // Additional Record Count

  return response;
}

udpSocket.on("message", (data: Buffer, remoteAddr: dgram.RemoteInfo) => {
  try {
    console.log(`Received data from ${remoteAddr.address}:${remoteAddr.port}`);

    const header = buildHeader({
      questionCount: 1,
    });

    const question = Buffer.from(
      "\x0c" +
        "codecrafters" +
        "\x02" +
        "io" +
        "\x00" + // QNAME
        "\x00\x01" + // QTYPE = 1
        "\x00\x01", // QCLASS = 1
      "latin1",
    );

    const response = Buffer.concat([
      new Uint8Array(header),
      new Uint8Array(question),
    ]);

    udpSocket.send(
      new Uint8Array(response),
      remoteAddr.port,
      remoteAddr.address,
    );
  } catch (e) {
    console.log(`Error sending data: ${e}`);
  }
});
