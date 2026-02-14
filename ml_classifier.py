"""
Machine Learning classifier for service detection from banners.

Replaces hardcoded socket.getservbyport() with intelligent banner analysis.
Trains from CSV file containing real banner examples.
"""

import pickle
from pathlib import Path
from typing import Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline


class BannerServiceClassifier:
    """
    ML-based service classifier using banner text.
    
    Learns to identify services from banner strings grabbed off open ports.
    Trains from CSV file (banner, service) for easy scaling.
    Much better than hardcoded port→service mapping.
    """
    
    def __init__(
        self,
        training_data_path: str = "training_data/training_data.csv",
        model_path: str = "pkl/banner_classifier_model.pkl"
    ):
        """
        Initialize classifier.
        
        Args:
            training_data_path: Path to CSV file with (banner, service) columns
            model_path: Path to saved model cache
        """
        self.training_data_path = Path(training_data_path)
        self.model_path = Path(model_path)
        self.model: Optional[Pipeline] = None
        self.is_trained = False
        
        # Try to load existing model from cache first
        if self.model_path.exists():
            self._load_model()
        else:
            # Load from CSV and train
            self._train_from_csv()
    
    def _train_from_csv(self) -> None:
        """Load training data from CSV and train model."""
        if not self.training_data_path.exists():
            print(f"⚠️  Training data file not found: {self.training_data_path}")
            print("   Creating model with default minimal data...")
            self._create_default_model()
            return
        
        try:
            # Read CSV file
            df = pd.read_csv(self.training_data_path)
            
            # Validate columns
            if 'banner' not in df.columns or 'service' not in df.columns:
                raise ValueError("CSV must have 'banner' and 'service' columns")
            
            # Remove any rows with missing data
            df = df.dropna(subset=['banner', 'service'])
            
            # Remove duplicates
            df = df.drop_duplicates(subset=['banner', 'service'])
            
            # Extract features and labels
            banners = df['banner'].astype(str).tolist()
            labels = df['service'].astype(str).tolist()
            
            print(f"✓ Loaded {len(banners)} training examples from {self.training_data_path}")
            print(f"  Services: {set(labels)}")
            
            # Train model
            self.train(banners, labels)
        
        except Exception as e:
            print(f"✗ Error loading training data: {e}")
            print("  Using default model instead...")
            self._create_default_model()
    
    def _create_default_model(self) -> None:
        """Create model with minimal hardcoded data (fallback)."""
        default_banners = [
            ("SSH-2.0-OpenSSH", "ssh"),
            ("SSH-2.0-libssh", "ssh"),
            ("Apache", "http"),
            ("nginx", "http"),
            ("IIS", "http"),
            ("FTP server", "ftp"),
            ("MySQL", "mysql"),
            ("PostgreSQL", "postgres"),
            ("SMTP", "smtp"),
            ("POP3", "pop3"),
            ("IMAP", "imap"),
        ]
        
        banners = [b[0] for b in default_banners]
        labels = [b[1] for b in default_banners]
        
        print("✓ Using default minimal training data")
        self.train(banners, labels)
    
    def train(self, banners: list, labels: list) -> None:
        """
        Train the classifier on banner→service mappings.
        
        Args:
            banners: List of banner strings
            labels: List of service names (must be same length as banners)
        """
        if len(banners) != len(labels):
            raise ValueError(f"Banners and labels length mismatch: {len(banners)} vs {len(labels)}")
        
        if len(banners) == 0:
            raise ValueError("Cannot train on empty data")
        
        print(f"  Training model on {len(banners)} examples...")
        
        # Create pipeline: TF-IDF vectorizer + Naive Bayes classifier
        self.model = Pipeline([
            ('tfidf', TfidfVectorizer(
                lowercase=True,
                stop_words='english',
                ngram_range=(1, 2),  # Unigrams and bigrams
                max_features=200,
                min_df=1,
                max_df=0.95
            )),
            ('classifier', MultinomialNB(alpha=1.0))
        ])
        
        # Train the model
        self.model.fit(banners, labels)
        self.is_trained = True
        
        # Save the trained model to cache
        self._save_model()
        
        print(f"✓ Model trained successfully!")
    
    def predict_service(self, banner: str) -> Tuple[str, float]:
        """
        Predict service type from a banner string.
        
        Args:
            banner: Banner text from open port (e.g., "SSH-2.0-OpenSSH_7.4")
            
        Returns:
            Tuple: (predicted_service, confidence_score)
            
        Example:
            service, confidence = classifier.predict_service("Apache/2.4.41")
            # Returns: ("http", 0.95)
        """
        if not self.is_trained or self.model is None:
            return "unknown", 0.0
        
        # Handle empty banner
        if not banner or banner.strip() == "":
            return "unknown", 0.0
        
        try:
            # Get prediction
            predicted_label = self.model.predict([banner])[0]
            
            # Get confidence (probability of predicted class)
            probabilities = self.model.predict_proba([banner])[0]
            confidence = float(np.max(probabilities))
            
            return predicted_label, confidence
        
        except Exception as e:
            print(f"⚠️  Error predicting service: {e}")
            return "unknown", 0.0
    
    def predict_service_with_fallback(
        self,
        banner: str,
        confidence_threshold: float = 0.2
    ) -> str:
        """
        Predict service with fallback to socket lookup.
        
        Args:
            banner: Banner string
            confidence_threshold: Minimum confidence to use ML prediction (lowered to 0.2 for all services)
            
        Returns:
            Service name with confidence percentage (either from ML or fallback)
        """
        if not banner:
            return "unknown"
        
        service, confidence = self.predict_service(banner)
        
        # Always show ML prediction with confidence for all services
        if confidence > 0.1:
            return f"{service} ({confidence:.0%})"
        
        # Otherwise try socket lookup (fallback)
        try:
            import socket
            # Try to get service by common ports
            for port in [80, 443, 22, 21, 25, 53, 3306, 5432]:
                try:
                    fallback_service = socket.getservbyport(port)
                    return f"{fallback_service} (fallback)"
                except:
                    pass
        except:
            pass
        
        # Last resort: return ML prediction anyway if available
        if service != "unknown":
            return f"{service} ({confidence:.0%})"
        
        return "unknown"
    
    def _save_model(self) -> None:
        """Save trained model to disk for quick loading."""
        if self.model is None:
            return
        
        try:
            with open(self.model_path, 'wb') as f:
                pickle.dump(self.model, f)
            print(f"✓ Model cached to {self.model_path}")
        except Exception as e:
            print(f"⚠️  Warning: Could not save model to cache: {e}")
    
    def _load_model(self) -> None:
        """Load trained model from disk cache."""
        try:
            with open(self.model_path, 'rb') as f:
                self.model = pickle.load(f)
                self.is_trained = True
            print(f"✓ Loaded cached model from {self.model_path}")
        except Exception as e:
            print(f"⚠️  Could not load cached model: {e}")
            print("   Retraining from CSV...")
            self._train_from_csv()
    
    def retrain_from_csv(self) -> None:
        """
        Force retrain model from CSV file.
        
        Call this after updating training_data.csv with new examples.
        Useful for continuous improvement.
        """
        print("Retraining model...")
        # Delete cache to force fresh training
        if self.model_path.exists():
            self.model_path.unlink()
        
        self._train_from_csv()
    
    def add_training_example(
        self,
        banner: str,
        service: str,
        csv_file: str = "training_data/training_data.csv"
    ) -> None:
        """
        Add single training example to CSV and retrain.
        
        Use this when user corrects a prediction.
        
        Args:
            banner: Banner string
            service: Correct service name
            csv_file: Path to training data CSV
        """
        csv_path = Path(csv_file)
        
        try:
            # Append to CSV
            with open(csv_path, 'a', encoding='utf-8') as f:
                f.write(f'{banner},{service}\n')
            
            print(f"✓ Added training example: {banner} → {service}")
            
            # Retrain model with updated data
            self.retrain_from_csv()
        
        except Exception as e:
            print(f"✗ Error adding training example: {e}")
    
    def get_training_stats(self) -> dict:
        """Get statistics about training data."""
        if not self.training_data_path.exists():
            return {"status": "No training data file"}
        
        try:
            df = pd.read_csv(self.training_data_path)
            return {
                "total_examples": len(df),
                "unique_services": len(df['service'].unique()),
                "services": df['service'].unique().tolist(),
                "examples_per_service": df['service'].value_counts().to_dict()
            }
        except Exception as e:
            return {"error": str(e)}


# Quick test
if __name__ == "__main__":
    print("Testing Banner Service Classifier...\n")
    
    # Initialize classifier
    classifier = BannerServiceClassifier()
    
    # Get training stats
    stats = classifier.get_training_stats()
    print("\nTraining Data Stats:")
    print(f"  Total examples: {stats.get('total_examples', 'N/A')}")
    print(f"  Unique services: {stats.get('unique_services', 'N/A')}")
    
    # Test predictions
    test_banners = [
        "SSH-2.0-OpenSSH_7.4",
        "Apache/2.4.41 (Ubuntu)",
        "nginx/1.18.0",
        "220 FTP server",
        "MySQL 5.7.31",
        "IMAP4rev1 server",
        "Unknown service banner",
    ]
    
    print("\nTest Predictions:")
    print("-" * 60)
    for banner in test_banners:
        service, confidence = classifier.predict_service(banner)
        print(f"  {banner}")
        print(f"    → {service} (confidence: {confidence:.0%})\n")
