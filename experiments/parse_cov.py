#!/usr/bin/env python3
"""Parse coverage-over-time from fuzzing runs into CSV (and an optional PNG plot).

libFuzzer: reads a run.log whose lines were timestamped by `ts -s` (first field =
           seconds since start); extracts the number after 'cov:'.
AFL++:     reads out/default/plot_data (relative_time, edges_found).

Usage:
  ./parse_cov.py lf  experiments/results/B/dict/run1/run.log          > dict_run1.csv
  ./parse_cov.py afl experiments/results/A/afl/run1/default/plot_data > afl_run1.csv
  ./parse_cov.py plot libFuzzer=lf.csv AFL=afl.csv -o A_compare.png   (needs matplotlib)
"""
import sys, re, csv


def parse_lf(path):
    rows, rx = [], re.compile(r'cov:\s*(\d+)')
    with open(path, errors='ignore') as f:
        for line in f:
            parts = line.split(None, 1)
            if not parts:
                continue
            try:
                t = float(parts[0])
            except ValueError:
                continue
            m = rx.search(line)
            if m:
                rows.append((t, int(m.group(1))))
    return rows


def parse_afl(path):
    rows, header = [], None
    with open(path, errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith('#'):
                header = [h.strip() for h in line[1:].split(',')]
                continue
            cols = [c.strip() for c in line.split(',')]
            d = dict(zip(header, cols)) if header else {}
            try:
                t = float(d.get('relative_time', cols[0]))
                cov = float(d.get('edges_found', cols[-1]))
            except (ValueError, IndexError):
                continue
            rows.append((t, cov))
    return rows


def emit(rows):
    w = csv.writer(sys.stdout)
    w.writerow(['seconds', 'coverage'])
    for t, c in rows:
        w.writerow([f'{t:.1f}', c])


def do_plot(args):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    out, series, i = 'cov.png', [], 0
    while i < len(args):
        if args[i] == '-o':
            out = args[i + 1]
            i += 2
            continue
        if '=' in args[i]:
            label, csvp = args[i].split('=', 1)
            series.append((label, csvp))
        i += 1
    for label, csvp in series:
        xs, ys = [], []
        with open(csvp) as f:
            r = csv.reader(f)
            next(r, None)
            for row in r:
                xs.append(float(row[0]))
                ys.append(float(row[1]))
        plt.plot(xs, ys, label=label)
    plt.xlabel('time (s)')
    plt.ylabel('coverage (edges)')
    plt.legend()
    plt.grid(True, alpha=.3)
    plt.tight_layout()
    plt.savefig(out, dpi=120)
    print('wrote', out)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    mode = sys.argv[1]
    if mode == 'lf':
        emit(parse_lf(sys.argv[2]))
    elif mode == 'afl':
        emit(parse_afl(sys.argv[2]))
    elif mode == 'plot':
        do_plot(sys.argv[2:])
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == '__main__':
    main()
