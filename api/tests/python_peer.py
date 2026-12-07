import asyncio
from pathlib import Path
import sys

import dhttpy


async def main(root, address):
    await dhttpy.init(peers={'server.dhttp.net': address},
                      root_certificates=(root / 'ca.crt').read_bytes())
    async with await dhttpy.Endpoint.load_from(root / 'alice') as alice:
        async with alice.get('https://server~/ok') as response:
            print(await response.text())


if __name__ == '__main__':
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2]))
