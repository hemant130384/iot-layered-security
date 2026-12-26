# iot-layered-security

**Manuscript:** *A Layered Security Framework for IoT-Enabled Business Operations: Authenticated Encryption and Machine-Learning-Based Intrusion Detection*

This repository accompanies the manuscript and contains available experiment code, selected result artifacts, and supporting documentation.

## Final Manuscript

The revised manuscript, including the Zenodo repository DOI, is available in the following formats:

- [Download Manuscript (Word)](https://raw.githubusercontent.com/hemant130384/iot-layered-security/main/iot-layered-security_Final_Manuscript_DOI.docx)
- [Download Manuscript (PDF)](https://raw.githubusercontent.com/hemant130384/iot-layered-security/main/iot-layered-security_Final_Manuscript_DOI.pdf) 

**Zenodo DOI:** [10.5281/zenodo.25650094](https://doi.org/10.5281/zenodo.25650094)

## Repository structure

- Root directory — final Word and PDF manuscript files.
- `src/` — available experiment and audit scripts.
- `notebooks/` — supplied model-experiment notebook.
- `reported_results/` — selected result tables.
- `docs/` — dataset provenance and reproducibility limitations.
- `requirements.txt` — Python dependencies.
- `CITATION.cff` — citation metadata.

## Reproducibility and data

The raw Edge-IIoTset dataset is not included. Obtain it from its original host and follow its terms. The exact historical input archive and acquisition timestamp were not retained, so this repository does not claim bit-for-bit regeneration of all historical results. The exact Ascon source commit and a fully matched implementation environment were also not preserved. See `docs/DATA_PROVENANCE.md` and `docs/REPRODUCIBILITY_AND_LIMITATIONS.md` before rerunning or interpreting results.

## Scientific scope

The work reports component-level evaluation of authenticated-encryption implementations and machine-learning intrusion detection using Edge-IIoTset. The cryptographic timing results should not be interpreted as an intrinsic algorithm-speed comparison, and the separate component tests should not be described as a fully integrated deployment.

## Citation

See `CITATION.cff` and the manuscript in `manuscript/`.

## Publication declarations

The author-confirmed funding, competing-interest, and authorship declarations are recorded in `PUBLICATION_DECLARATIONS.md`.

## License and rights

The MIT License applies to original software code and associated software documentation only. It does not license the manuscript or third-party datasets/materials. See `MANUSCRIPT_AND_DATA_NOTICE.md`.
