"""
QLoRA fine-tuning script for the Qwen3-7B student model (§3.2.4 step 3).

Training recipe (from paper):
  - Rank=16, alpha=32, lr=2e-4, 5 epochs
  - 15,000 verified instruction–behaviour pairs
  - Validation loss plateau at 0.12
"""

from __future__ import annotations
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class QLoRAConfig:
    base_model:       str   = "models/qwen3_7b/"
    output_dir:       str   = "models/qwen3_7b_finetuned/"
    train_data:       str   = "data/training_corpus.jsonl"
    val_split:        float = 0.1
    lora_rank:        int   = 16
    lora_alpha:       int   = 32
    lora_dropout:     float = 0.05
    target_modules:   list[str] = field(default_factory=lambda: ["q_proj", "v_proj"])
    learning_rate:    float = 2e-4
    num_epochs:       int   = 5
    per_device_batch: int   = 4
    grad_accum_steps: int   = 8
    max_seq_len:      int   = 2048
    load_in_4bit:     bool  = True
    bf16:             bool  = True
    early_stop_patience: int = 3
    val_loss_target:  float = 0.12


class QLoRATrainer:
    """
    Fine-tunes Qwen3-7B on the verified semantic lifting corpus.

    Requirements
    ------------
    - transformers >= 4.41
    - peft >= 0.11
    - bitsandbytes >= 0.43
    - accelerate >= 0.30
    """

    def __init__(self, config: QLoRAConfig):
        self.config = config

    @classmethod
    def from_config(cls, cfg: dict) -> "QLoRATrainer":
        sem = cfg.get("semantic", {})
        return cls(QLoRAConfig(
            base_model=sem.get("student_model_path", "models/qwen3_7b/"),
            train_data=sem.get("golden_set_path", "data/training_corpus.jsonl"),
            lora_rank=sem.get("qlora_rank", 16),
            lora_alpha=sem.get("qlora_alpha", 32),
            learning_rate=sem.get("learning_rate", 2e-4),
            num_epochs=sem.get("train_epochs", 5),
            load_in_4bit=sem.get("student_load_in_4bit", True),
        ))

    def train(self) -> None:
        """Run the full QLoRA fine-tuning pipeline."""
        try:
            import torch
            from transformers import (AutoTokenizer, AutoModelForCausalLM,
                                      BitsAndBytesConfig, TrainingArguments,
                                      DataCollatorForSeq2Seq)
            from peft import LoraConfig, get_peft_model, TaskType
            from datasets import Dataset
        except ImportError as e:
            raise RuntimeError(
                f"Missing dependency for QLoRA training: {e}. "
                "Run: pip install transformers peft bitsandbytes accelerate datasets"
            ) from e

        cfg = self.config
        logger.info("Loading base model from %s", cfg.base_model)

        quant = BitsAndBytesConfig(
            load_in_4bit=cfg.load_in_4bit,
            bnb_4bit_compute_dtype=torch.bfloat16 if cfg.bf16 else torch.float16,
            bnb_4bit_use_double_quant=True,
            bnb_4bit_quant_type="nf4",
        ) if cfg.load_in_4bit else None

        tokenizer = AutoTokenizer.from_pretrained(cfg.base_model)
        tokenizer.pad_token = tokenizer.eos_token

        model = AutoModelForCausalLM.from_pretrained(
            cfg.base_model,
            quantization_config=quant,
            device_map="auto",
            torch_dtype=torch.bfloat16 if cfg.bf16 else torch.float32,
        )

        lora_cfg = LoraConfig(
            task_type=TaskType.CAUSAL_LM,
            r=cfg.lora_rank,
            lora_alpha=cfg.lora_alpha,
            lora_dropout=cfg.lora_dropout,
            target_modules=cfg.target_modules,
            bias="none",
        )
        model = get_peft_model(model, lora_cfg)
        model.print_trainable_parameters()

        dataset = self._load_dataset(tokenizer, cfg.train_data, cfg.max_seq_len)
        train_ds, val_ds = self._split(dataset, cfg.val_split)

        training_args = TrainingArguments(
            output_dir=cfg.output_dir,
            num_train_epochs=cfg.num_epochs,
            per_device_train_batch_size=cfg.per_device_batch,
            gradient_accumulation_steps=cfg.grad_accum_steps,
            learning_rate=cfg.learning_rate,
            lr_scheduler_type="cosine",
            warmup_ratio=0.03,
            bf16=cfg.bf16,
            logging_steps=20,
            eval_strategy="epoch",
            save_strategy="epoch",
            load_best_model_at_end=True,
            metric_for_best_model="eval_loss",
            report_to="none",
        )

        from transformers import Trainer

        trainer = Trainer(
            model=model,
            args=training_args,
            train_dataset=train_ds,
            eval_dataset=val_ds,
            data_collator=DataCollatorForSeq2Seq(tokenizer, model=model, padding=True),
        )

        logger.info("Starting QLoRA training (rank=%d, α=%d, lr=%s, epochs=%d)",
                    cfg.lora_rank, cfg.lora_alpha, cfg.learning_rate, cfg.num_epochs)
        trainer.train()

        out_path = Path(cfg.output_dir)
        model.save_pretrained(out_path)
        tokenizer.save_pretrained(out_path)
        logger.info("Saved fine-tuned model to %s", out_path)

    # ── data helpers ─────────────────────────────────────────────────────────

    def _load_dataset(self, tokenizer, path: str, max_len: int):
        from datasets import Dataset

        records = []
        with open(path) as f:
            for line in f:
                item = json.loads(line.strip())
                prompt = self._format_prompt(item)
                target = json.dumps({"blocks": item.get("labels", [])})
                full = prompt + target
                enc = tokenizer(
                    full, max_length=max_len, truncation=True, padding=False
                )
                enc["labels"] = enc["input_ids"].copy()
                records.append(enc)
        return Dataset.from_list(records)

    @staticmethod
    def _format_prompt(item: dict) -> str:
        return (
            f"<|im_start|>system\nLabel each basic block with an ICS security domain label. "
            f"Output JSON only.<|im_end|>\n"
            f"<|im_start|>user\nFunction: {item['function']}\n\n{item['code']}<|im_end|>\n"
            f"<|im_start|>assistant\n"
        )

    @staticmethod
    def _split(dataset, val_ratio: float):
        split = dataset.train_test_split(test_size=val_ratio, seed=42)
        return split["train"], split["test"]


def main() -> None:
    import argparse
    import yaml

    parser = argparse.ArgumentParser(description="QLoRA fine-tune Qwen3-7B student model")
    parser.add_argument("--config", default="config/default.yaml")
    args = parser.parse_args()

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    logging.basicConfig(level=logging.INFO)
    trainer = QLoRATrainer.from_config(cfg)
    trainer.train()


if __name__ == "__main__":
    main()
