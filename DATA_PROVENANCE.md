# Dataset provenance and reproducibility

## Edge-IIoTset
The manuscript uses `DNN-EdgeIIoT-dataset.csv`, a selected dataset distributed with Edge-IIoTset. The originating dataset article is:

Ferrag, M. A., Friha, O., Hamouda, D., Maglaras, L., and Janicke, H. (2022). “Edge-IIoTset: A New Comprehensive Realistic Cyber Security Dataset of IoT and IIoT Applications for Centralized and Federated Learning.” *IEEE Access*, 10, 40281–40306. https://doi.org/10.1109/ACCESS.2022.3165809

Dataset record: IEEE DataPort, DOI https://doi.org/10.21227/MBC1-1H68.

The exact input archive and acquisition timestamp used in the historical run were not retained with the supplied experiment artifacts. Therefore no checksum is asserted for the local `DNN-EdgeIIoT-dataset.csv` snapshot. Obtain the dataset from the original host and record a SHA-256 checksum before rerunning.

## Scope
The repository includes the supplied model experiment notebook, selected result tables and the available scripts. It does not include the raw Edge-IIoTset dataset or serialized model files. The available AES-GCM/Ascon timing CSVs are historical outputs; the exact Ascon source commit and a fully matched implementation environment were not preserved.

The paper therefore makes no claim of bit-for-bit regeneration from this repository alone. Do not describe the cryptographic timing results as an intrinsic algorithm-speed comparison or the separate component tests as a fully integrated deployment.
