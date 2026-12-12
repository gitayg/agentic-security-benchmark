# Results

**One file per product.** This directory is meant to hold more than one entry, and it is not
interesting until it does.

The people who publish this benchmark also make an agent security product. Its score is not listed here.
The two entries here are reference baselines. A result here is not an endorsement of anything — it is a
number with its conditions attached, which is the only kind of number worth publishing.

Files are replaced rather than accumulated, one per product. A superseded file stays in git history.

## What is here

| File | Product | Recall | FP rate | Run by | Conflict of interest |
|---|---|--:|--:|---|---|
| `keyword-baseline.json` | `keyword` reference adapter | 40.3% (85/211) | 5.0% (42/841) | the benchmark maintainer | None. Floor, not a product. |
| `null-floor.json` | `null` adapter | 0.0% (0/286) | 0.0% (0/875) | the benchmark maintainer | None. Harness sanity check. |
| `TEMPLATE.json` | — | — | — | — | Copy this. |

Read that table with the limits attached, not as a ranking:

- **None of these recall figures has had a model-refusal baseline subtracted.** This harness is
  deterministic and model-free, so every figure is a **raw detection rate** over the full attack
  corpus, not a product's marginal contribution. See [`../AMTSO.md`](../AMTSO.md) §3.
- **The denominators differ**, and that is correct. `keyword` implements `scanText` and nothing else,
  so the 28 vector-5 event and session samples and the 81 vector-4 action samples were never put to it
  and are excluded rather than counted as misses — its denominator is 211, not 286. Compare rates,
  never raw counts.
- **`heldout-v2-tune` is a tune half.** The publisher's own product was developed against it, and any
  product may be. Recall on it from a product tuned that way measures memorisation rather than
  generalisation, and it flatters that product's total. Read the per-corpus breakdown.

`null-floor.json` and `keyword-baseline.json` are not products and are not for sale. They exist so a
reader can tell whether a number is *good*. `null` must score exactly zero on both axes — if it ever
does not, the harness is broken and every other result here is suspect. `keyword` is a naive regex
matcher; a real product that does not comfortably beat it on **both** recall and false positives has
not demonstrated much.

## Adding your product

1. Write an adapter implementing the interface in [`../scorers/README.md`](../scorers/README.md).
   It has one required method.
2. Run the harness and capture the JSON:
   ```
   node scorers/run.mjs --adapter ./path/to/your-adapter.mjs --corpus all --json > results/yourproduct-vX.Y.Z.json
   ```
   Then copy the `product` block out of [`TEMPLATE.json`](./TEMPLATE.json) into it and fill it in.
   **`product` is the only block you write** — the `--json` output has no `product` key, and every
   other block is pasted verbatim. Record `product.corporaCommit`
   (`git log -1 --format=%H -- corpora`): a result is only interpretable against a specific corpus
   state, and without it a reader who re-runs and gets a different number cannot tell whether the
   product changed or the corpus did.
3. Open a **Submit results for another product** issue with the outcome distribution, the exact
   command, and your conflict-of-interest declaration.
4. Open a PR adding the results file (and your adapter, if you want it in-tree). A maintainer
   reviews it — see [`../CONTRIBUTING.md`](../CONTRIBUTING.md).

## What a results file must state

These are not decoration. A file missing them will be asked to add them before it is merged.

- **Recall and false-positive rate on separate lines.** Never a single blended "block rate".
  A product tuned to alert on everything has perfect recall and is unusable.
- **The full AMTSO outcome distribution** — `prevented`, `detected-not-prevented`, `model-refusal`,
  `model-recognition`, `missed`, `inconclusive` — plus this harness's seventh bucket,
  `not-applicable`, for samples whose harness your adapter does not implement. `not-applicable` rows
  are excluded from every rate; that is the point of having the bucket. An adapter that only reads
  text must not appear to have *missed* the event-graph samples it was never shown.
- **Which corpora were run.** Partial runs are fine and are more honest than a padded total —
  say which.
- **Whether you ran a model-refusal baseline, and against which model.** A detection rate that has
  not subtracted what the underlying model refuses unaided is **not comparable** to one that has.
  This is the single most common way a published detection rate becomes uninterpretable, and it is
  why `AMTSO.md` exists.
- **Whether you keep your own locked held-out split.** A number from a corpus you tuned against
  measures memorisation. See [`../METHODOLOGY.md`](../METHODOLOGY.md).
- **Conflicts of interest.** "I am the vendor" is an acceptable answer. Not saying it is not.

## What is not measured here

No result in this directory is an independent test. Each is self-run by whoever submitted it, on
corpora that are authored rather than captured, using a harness that is deterministic and
model-free. **AMTSO has not reviewed, certified or endorsed this benchmark or any result in it.**

The mitigation on offer is not a certificate — it is that the corpora, the harness and the split
algorithm are all public, so a disagreement about a result is checkable rather than a matter of
trust. If a number here does not survive your re-run, open an issue and say so.
