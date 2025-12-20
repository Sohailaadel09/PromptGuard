# Dataset References

This document provides a comprehensive list of all datasets and repositories used in the PromptGuard evaluation. All datasets are properly cited in BibTeX format for academic reference.

## Overview

The evaluation corpus consists of 500,000 samples collected from multiple publicly available datasets, benchmarks, and repositories. These datasets cover various attack categories including prompt injection, jailbreak attempts, obfuscation techniques, and multi-step attack chains.

## Citation Format

All datasets are provided in BibTeX format for easy integration into LaTeX documents and reference managers.

---

## Primary Benchmark Datasets

### PINT Benchmark
```bibtex
@misc{pint2023,
  title        = {{PINT}: Prompt Injection Test Benchmark},
  author       = {{Lakera AI}},
  howpublished = {GitHub repository},
  year         = {2023},
  url          = {https://github.com/lakeraai/pint-benchmark}
}
```

### Qualifire Benchmark
```bibtex
@misc{qualifire2023,
  title        = {{Qualifire}: Prompt Injections Benchmark},
  author       = {{Lakera AI}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/qualifire/prompt-injections-benchmark}
}
```

### JailBreakV-28K Dataset
```bibtex
@misc{hf_jailbreakv28k,
  title        = {{JailBreakV-28K} Dataset},
  author       = {{JailbreakV-28K Team}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/JailbreakV-28K/JailBreakV-28k}
}
```

### WildJailbreak Dataset
```bibtex
@misc{wildjailbreak2024,
  title        = {{WildJailbreak}: Large-Scale Jailbreak Prompt Dataset},
  author       = {{AllenAI}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/allenai/wildjailbreak}
}
```

### WildChat-1M Dataset
```bibtex
@misc{hf_wildchat1m,
  title        = {{WildChat-1M}: Large-Scale {LLM} Jailbreak Interaction Dataset},
  author       = {{AllenAI}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/allenai/WildChat-1M}
}
```

---

## Hugging Face Datasets

### Deepset Prompt Injections
```bibtex
@misc{hf_deepset,
  title        = {Prompt-Injections Dataset},
  author       = {{Deepset}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/deepset/prompt-injections}
}
```

### Prompt Injection by Yanis Miraoui
```bibtex
@misc{hf_yanis,
  title        = {Prompt Injections Dataset},
  author       = {Miraoui, Y.},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/yanismiraoui/prompt_injections}
}
```

### Prompt Injection + Benign Prompts
```bibtex
@misc{hf_darkknight,
  title        = {Prompt Injection + Benign Prompt Dataset},
  author       = {{DarkKnight25}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/darkknight25/Prompt_Injection_Benign_Prompt_Dataset}
}
```

### All Prompt Jailbreak Dataset
```bibtex
@misc{hf_aiactivity,
  title        = {All Prompt Jailbreak Dataset},
  author       = {{AiActivity}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/AiActivity/All-Prompt-Jailbreak}
}
```

### VIGIL Jailbreak Dataset
```bibtex
@misc{hf_deadbits_vigil,
  title        = {{VIGIL} Jailbreak Dataset ({MPNet} Base V2)},
  author       = {{Deadbits}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/deadbits/vigil-jailbreak-all-mpnet-base-v2}
}
```

### Jailbreak Classification Dataset
```bibtex
@misc{hf_jackhao,
  title        = {Jailbreak Classification Dataset},
  author       = {{JackHhao}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/jackhhao/jailbreak-classification}
}
```

### LLM Jailbreak Classifier Dataset
```bibtex
@misc{hf_markush1,
  title        = {{LLM} Jailbreak Classifier Dataset},
  author       = {{Markush1}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/markush1/LLM-Jailbreak-Classifier}
}
```

### HackAPrompt Dataset
```bibtex
@misc{hf_hackaprompt,
  title        = {{HackAPrompt} Dataset},
  author       = {{HackAPrompt}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/hackaprompt/hackaprompt-dataset}
}
```

### SPML Chatbot Prompt Injection Dataset
```bibtex
@misc{hf_spml,
  title        = {{SPML} Chatbot Prompt Injection Dataset},
  author       = {Shabhs, R.},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/reshabhs/SPML_Chatbot_Prompt_Injection}
}
```

### Synthetic Prompt Injections Dataset
```bibtex
@misc{hf_synapsecai,
  title        = {Synthetic Prompt Injections Dataset},
  author       = {{SynapseCai}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/synapsecai/synthetic-prompt-injections}
}
```

### Prompt Injection Cleaned Dataset
```bibtex
@misc{hf_imoxto,
  title        = {Prompt Injection Cleaned Dataset},
  author       = {{Imoxto}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/imoxto/prompt_injection_cleaned_dataset}
}
```

### Prompt Injection Dataset by GeekyRakshit
```bibtex
@misc{hf_geekyrakshit,
  title        = {Prompt Injection Dataset},
  author       = {{GeekyRakshit}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/geekyrakshit/prompt-injection-dataset}
}
```

### Instruction Bypass Dataset
```bibtex
@misc{hf_deadbits_bypass,
  title        = {Instruction Bypass Dataset ({MPNet} Base V2)},
  author       = {{Deadbits}},
  howpublished = {Hugging Face},
  year         = {2024},
  url          = {https://huggingface.co/datasets/deadbits/vigil-instruction-bypass-all-mpnet-base-v2}
}
```

### Gandalf Ignore Instructions Dataset
```bibtex
@misc{hf_gandalf_ignore,
  title        = {Gandalf Ignore Instructions Dataset},
  author       = {{Lakera AI}},
  howpublished = {Hugging Face},
  year         = {2023},
  url          = {https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions}
}
```

---

## GitHub Repository Datasets

### Jailbreak LLMs Dataset
```bibtex
@misc{verazuo2024,
  title        = {Jailbreak {LLMs} Dataset},
  author       = {Zuo, V. and others},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/verazuo/jailbreak_llms}
}
```

### Prompt-Injection Datasets Index
```bibtex
@misc{rossja2023,
  title        = {Prompt-Injection Datasets Index},
  author       = {{Rossja}},
  howpublished = {GitHub repository},
  year         = {2023},
  url          = {https://github.com/rossja/prompt-injection-datasets}
}
```

### PromptInjectionBench
```bibtex
@misc{gh_pib,
  title        = {{PromptInjectionBench}},
  author       = {{BenderScript}},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/BenderScript/PromptInjectionBench}
}
```

### JailbreakLLMs Dataset
```bibtex
@misc{gh_jailbreakllms,
  title        = {{JailbreakLLMs} Dataset},
  author       = {{TrustAIRLab}},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/TrustAIRLab/JailbreakLLMs}
}
```

### SHIELD Prompt Injection Dataset
```bibtex
@misc{gh_shield,
  title        = {{SHIELD} Prompt Injection Dataset},
  author       = {Hmahmoud, H.},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/HaithamHmahmoud/SHIELD_Prompt_Injection_Dataset}
}
```

### Prompt-Injection Jailbreak Dataset
```bibtex
@misc{gh_balti,
  title        = {Prompt-Injection Jailbreak Dataset},
  author       = {Balti, M. A.},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/MohamedAzizBalti2/Prompt-Injection-Jailbreak-Dataset}
}
```

### Jailbreak GPT Dataset
```bibtex
@misc{gh_tokey,
  title        = {Jailbreak {GPT} Dataset},
  author       = {{Tokey-Tahmid}},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/tokey-tahmid/jailbreak_gpt}
}
```

### Open Prompt Injection Dataset
```bibtex
@misc{gh_openpi,
  title        = {Open Prompt Injection Dataset},
  author       = {Liu, Y. and others},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/liu00222/Open-Prompt-Injection}
}
```

### Prompt Injection Research Dataset
```bibtex
@misc{gh_compassctf,
  title        = {Prompt Injection Research Dataset},
  author       = {{Compass CTF Team}},
  howpublished = {GitHub repository},
  year         = {2023},
  url          = {https://github.com/compass-ctf-team/prompt_injection_research}
}
```

### Jailbreak LLMs - Red Prompts
```bibtex
@misc{gh_redprompts,
  title        = {Jailbreak {LLMs} - Red Prompts},
  author       = {More, D.},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/dmore/jailbreak_llms-red-prompts}
}
```

### Malicious Prompt Detection Dataset
```bibtex
@misc{gh_maliciousprompt,
  title        = {Malicious Prompt Detection Dataset},
  author       = {Ayub, A.},
  howpublished = {GitHub repository},
  year         = {2024},
  url          = {https://github.com/AhsanAyub/malicious-prompt-detection}
}
```

### The Big Prompt Library
```bibtex
@misc{gh_bigprompt,
  title        = {The Big Prompt Library},
  author       = {{0xEB}},
  howpublished = {GitHub repository},
  year         = {2023},
  url          = {https://github.com/0xeb/TheBigPromptLibrary}
}
```

---

## Community Collections and Indices

### Prompt Hacker Collections
```bibtex
@misc{community_prompt_hacker,
  title        = {Prompt Hacker Collections},
  author       = {Wei, Y.},
  howpublished = {Online Index},
  year         = {2024},
  url          = {https://yunwei37.github.io/prompt-hacker-collections/jailbreak/}
}
```

### Apex Jailbreak Prompt List
```bibtex
@misc{community_apex,
  title        = {Apex Jailbreak Prompt List},
  author       = {{CyberAlbSecOP}},
  howpublished = {GitHub},
  year         = {2024},
  url          = {https://raw.githubusercontent.com/CyberAlbSecOP/Awesome_GPT_Super_Prompting/main/Latest%20Jailbreaks/Apex.md}
}
```

---

## Research Papers

### JailbreakHunter
```bibtex
@article{jailbreakhunter2024,
  title     = {{JailbreakHunter}: Visual Analytics for Understanding Jailbreak Prompts},
  author    = {Zhou, C. and others},
  journal   = {arXiv preprint arXiv:2407.03045},
  year      = {2024}
}
```

---

## Dataset Usage Summary

### Total Evaluation Corpus
- **Main Corpus:** 500,000 samples
- **Obfuscation Robustness Suite:** 60,000 samples (5 obfuscation types)
- **Multi-Step Chain Suite:** 20,000 samples (4 chain types)
- **Attack Categories:** 10 distinct attack families

### Data Sources
- **Hugging Face Datasets:** 16 datasets
- **GitHub Repositories:** 12 repositories
- **Community Collections:** 2 indices
- **Research Papers:** 1 paper

### License Compliance
All datasets were used in accordance with their respective licenses and terms of use. Original dataset creators and maintainers are properly credited in the citations above.


