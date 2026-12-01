"""Join retained client/lab and provider records, without generating traffic."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def key(record):
    values = tuple(record[field] for field in (
        "protocol", "stage", "connectionID", "streamID", "bindingName", "kind"
    ))
    if not all(isinstance(value, str) and value for value in values):
        raise ValueError("incomplete correlation key")
    return values


def assemble(lab, provider):
    if not isinstance(lab['runID'], str) or not lab['runID'] or lab['runID'] != provider['runID']:
        raise ValueError("runID mismatch")
    events = {}
    for event in provider['events']:
        identity = key(event)
        expected = set(('protocol', 'stage', 'connectionID', 'streamID', 'bindingName', 'kind', 'atMs', 'source'))
        if event['kind'] == 'connect-response':
            expected.add('httpStatus')
        if set(event) != expected or event['source'] != 'provider' or identity in events:
            raise ValueError("invalid or duplicate provider event")
        events[identity] = {field: value for field, value in event.items() if field != 'protocol'}

    report = lab['report']
    for transport in report['transports']:
        for phase in transport['phases']:
            if phase['stage'] == 'denied-third' and len(phase['streams']) != 3:
                raise ValueError("denied-third: missing client C attempt")
            streams = list(phase['streams']) + [phase[field] for field in (
                'rejectedGrant', 'rejectedOldGrant', 'rejectedNewStream') if field in phase]
            for stream in streams:
                if 'observation' in stream or stream['connectionID'] != phase['connectionID']:
                    raise ValueError("embedded observation or wrong phase connection")
                kind = {'Stopped': 'policy-stop', 'Denied': 'connect-response'}.get(stream['state'])
                if kind:
                    identity = key(dict(stream, protocol=transport['protocol'], stage=phase['stage'], kind=kind))
                    if identity not in events:
                        raise ValueError(f"no matching provider {kind} for {identity[:2]}")
                    stream['observation'] = events.pop(identity)
    if events:
        raise ValueError("unmatched provider events")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('infra', 'lab', 'provider', 'initial_ready', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        report = assemble(load(args.lab), load(args.provider))
        load(args.initial_ready)
        with tempfile.NamedTemporaryFile(dir=args.output.parent, mode='w') as draft:
            json.dump(report, draft, allow_nan=False)
            draft.flush()
            subprocess.run([args.infra.resolve() / 'bin/check-managed-endpoint-sessions',
                            draft.name, args.initial_ready], check=True)
            os.link(draft.name, args.output)
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'unqualified: {error}\n')


if __name__ == '__main__':
    main()
