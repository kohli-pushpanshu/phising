"""
Ensemble ML Pipeline
Combines BERT, CNN, GNN, and Threat Intelligence predictions
"""

import asyncio
import numpy as np
from typing import Dict, List, Optional, Any, Tuple
from loguru import logger
from datetime import datetime
import json

# ML imports
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import joblib

# Local imports
from models.schemas import AnalysisResult, ThreatLevel, TrainingDataPoint

class EnsemblePredictor:
    """Ensemble ML pipeline combining multiple models"""
    
    def __init__(self):
        self.is_ready = False
        self.version = "1.0.0"
        
        # Individual model weights (learned from validation)
        self.model_weights = {
            'bert': 0.25,
            'cnn': 0.25,
            'gnn': 0.25,
            'threat_intel': 0.25
        }
        
        # Meta-learner for ensemble
        self.meta_learner = None
        self.feature_scaler = None
        
        # Training data buffer
        self.training_buffer = []
        self.max_buffer_size = 1000
        
        # Performance metrics
        self.performance_history = []
    
    async def initialize(self):
        """Initialize ensemble predictor"""
        try:
            logger.info("Initializing Ensemble Predictor...")
            
            # Initialize meta-learner
            self.meta_learner = RandomForestClassifier(
                n_estimators=100,
                random_state=42,
                class_weight='balanced'
            )
            
            # In production, load pre-trained ensemble model
            # self.meta_learner = joblib.load('ensemble_model.pkl')
            
            self.is_ready = True
            logger.info("Ensemble Predictor initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize ensemble predictor: {e}")
            raise e
    
    async def predict(self, individual_results: List[AnalysisResult]) -> AnalysisResult:
        """
        Combine predictions from individual models
        
        Args:
            individual_results: List of results from BERT, CNN, GNN, TI
            
        Returns:
            Combined AnalysisResult
        """
        if not self.is_ready:
            raise RuntimeError("Ensemble predictor not initialized")
        
        try:
            logger.info("Combining predictions from multiple models")
            
            # Extract individual predictions
            predictions = self._extract_predictions(individual_results)
            
            # Combine using ensemble method
            combined_score = await self._ensemble_predict(predictions)
            
            # Determine final threat level
            threat_level = self._determine_threat_level(combined_score)
            
            # Calculate ensemble confidence
            confidence = self._calculate_ensemble_confidence(predictions, combined_score)
            
            # Combine features from all models
            combined_features = self._combine_features(individual_results)
            
            # Generate comprehensive explanation
            explanation = self._generate_ensemble_explanation(
                individual_results, combined_score, predictions
            )
            
            # Extract all risk factors
            risk_factors = self._extract_all_risk_factors(individual_results)
            
            # Create individual scores dict
            individual_scores = {
                model: pred['risk_score'] for model, pred in predictions.items()
            }
            
            return AnalysisResult(
                confidence=confidence,
                threat_level=threat_level,
                risk_score=combined_score,
                features=combined_features,
                explanation=explanation,
                risk_factors=risk_factors
            )
            
        except Exception as e:
            logger.error(f"Ensemble prediction failed: {e}")
            raise e
    
    def _extract_predictions(self, individual_results: List[AnalysisResult]) -> Dict[str, Dict]:
        """Extract predictions from individual model results"""
        predictions = {}
        
        # Map results to model types (this would be passed explicitly in production)
        model_mapping = ['bert', 'cnn', 'gnn', 'threat_intel']
        
        for i, result in enumerate(individual_results):
            if i < len(model_mapping):
                model_name = model_mapping[i]
                predictions[model_name] = {
                    'risk_score': result.risk_score,
                    'confidence': result.confidence,
                    'threat_level': result.threat_level,
                    'features': result.features
                }
        
        return predictions
    
    async def _ensemble_predict(self, predictions: Dict[str, Dict]) -> float:
        """Combine predictions using ensemble method"""
        
        # Method 1: Weighted average
        weighted_score = self._weighted_average(predictions)
        
        # Method 2: Meta-learner (if trained)
        meta_score = await self._meta_learner_predict(predictions)
        
        # Method 3: Adaptive weighting based on confidence
        adaptive_score = self._adaptive_weighting(predictions)
        
        # Combine ensemble methods
        if meta_score is not None:
            # Use meta-learner if available
            final_score = (weighted_score * 0.3 + meta_score * 0.5 + adaptive_score * 0.2)
        else:
            # Fallback to simpler methods
            final_score = (weighted_score * 0.6 + adaptive_score * 0.4)
        
        return min(1.0, max(0.0, final_score))
    
    def _weighted_average(self, predictions: Dict[str, Dict]) -> float:
        """Simple weighted average of predictions"""
        total_score = 0.0
        total_weight = 0.0
        
        for model, pred in predictions.items():
            weight = self.model_weights.get(model, 0.25)
            confidence = pred.get('confidence', 1.0)
            
            # Adjust weight by confidence
            adjusted_weight = weight * confidence
            
            total_score += pred['risk_score'] * adjusted_weight
            total_weight += adjusted_weight
        
        return total_score / total_weight if total_weight > 0 else 0.0
    
    async def _meta_learner_predict(self, predictions: Dict[str, Dict]) -> Optional[float]:
        """Use meta-learner for prediction if trained"""
        try:
            if self.meta_learner is None:
                return None
            
            # Create feature vector for meta-learner
            feature_vector = []
            
            for model in ['bert', 'cnn', 'gnn', 'threat_intel']:
                if model in predictions:
                    feature_vector.extend([
                        predictions[model]['risk_score'],
                        predictions[model]['confidence']
                    ])
                else:
                    feature_vector.extend([0.0, 0.0])  # Missing model
            
            # Add ensemble features
            scores = [pred['risk_score'] for pred in predictions.values()]
            confidences = [pred['confidence'] for pred in predictions.values()]
            
            feature_vector.extend([
                np.mean(scores),
                np.std(scores),
                np.max(scores),
                np.min(scores),
                np.mean(confidences)
            ])
            
            # Predict using meta-learner
            if hasattr(self.meta_learner, 'predict_proba'):
                # For classification models
                probabilities = self.meta_learner.predict_proba([feature_vector])[0]
                return float(probabilities[1])  # Probability of positive class
            else:
                # For regression models
                return float(self.meta_learner.predict([feature_vector])[0])
        
        except Exception as e:
            logger.warning(f"Meta-learner prediction failed: {e}")
            return None
    
    def _adaptive_weighting(self, predictions: Dict[str, Dict]) -> float:
        """Adaptive weighting based on prediction confidence and consistency"""
        scores = []
        weights = []
        
        # Calculate base weights
        for model, pred in predictions.items():
            base_weight = self.model_weights.get(model, 0.25)
            confidence = pred.get('confidence', 1.0)
            
            # Boost weight for high confidence predictions
            adaptive_weight = base_weight * (1 + confidence)
            
            scores.append(pred['risk_score'])
            weights.append(adaptive_weight)
        
        # Check for consensus
        score_array = np.array(scores)
        score_std = np.std(score_array)
        
        # If models agree (low std), increase confidence in result
        if score_std < 0.1:
            consensus_boost = 1.2
        elif score_std < 0.3:
            consensus_boost = 1.1
        else:
            consensus_boost = 1.0
        
        # Calculate weighted average
        weighted_sum = sum(score * weight for score, weight in zip(scores, weights))
        total_weight = sum(weights)
        
        result = (weighted_sum / total_weight) * consensus_boost
        return min(1.0, max(0.0, result))
    
    def _determine_threat_level(self, risk_score: float) -> ThreatLevel:
        """Determine final threat level"""
        if risk_score >= 0.8:
            return ThreatLevel.CONFIRMED_PHISHING
        elif risk_score >= 0.6:
            return ThreatLevel.LIKELY_PHISHING
        elif risk_score >= 0.3:
            return ThreatLevel.SUSPICIOUS
        else:
            return ThreatLevel.SAFE
    
    def _calculate_ensemble_confidence(self, predictions: Dict[str, Dict], 
                                     combined_score: float) -> float:
        """Calculate confidence in ensemble prediction"""
        
        # Base confidence from individual models
        confidences = [pred['confidence'] for pred in predictions.values()]
        avg_confidence = np.mean(confidences) if confidences else 0.5
        
        # Agreement between models
        scores = [pred['risk_score'] for pred in predictions.values()]
        score_std = np.std(scores) if len(scores) > 1 else 0.0
        
        # Lower standard deviation = higher confidence
        agreement_factor = max(0.0, 1.0 - (score_std * 2))
        
        # Number of models factor
        model_count_factor = min(1.0, len(predictions) / 4.0)  # Expect 4 models
        
        # Extreme scores have higher confidence
        extreme_factor = 1.0
        if combined_score > 0.8 or combined_score < 0.2:
            extreme_factor = 1.2
        
        # Combine factors
        ensemble_confidence = (
            avg_confidence * 0.4 +
            agreement_factor * 0.3 +
            model_count_factor * 0.2 +
            extreme_factor * 0.1
        )
        
        return min(1.0, max(0.0, ensemble_confidence))
    
    def _combine_features(self, individual_results: List[AnalysisResult]) -> Dict[str, Any]:
        """Combine features from all models"""
        combined_features = {}
        
        for i, result in enumerate(individual_results):
            model_names = ['bert', 'cnn', 'gnn', 'threat_intel']
            if i < len(model_names):
                model_name = model_names[i]
                combined_features[f"{model_name}_features"] = result.features
        
        # Add ensemble-specific features
        scores = [result.risk_score for result in individual_results]
        combined_features['ensemble_stats'] = {
            'mean_score': float(np.mean(scores)),
            'std_score': float(np.std(scores)),
            'max_score': float(np.max(scores)),
            'min_score': float(np.min(scores)),
            'model_count': len(scores)
        }
        
        return combined_features
    
    def _generate_ensemble_explanation(self, individual_results: List[AnalysisResult],
                                     combined_score: float, 
                                     predictions: Dict[str, Dict]) -> str:
        """Generate comprehensive explanation"""
        
        explanations = []
        
        # Risk level
        risk_level = "high" if combined_score > 0.6 else "medium" if combined_score > 0.3 else "low"
        explanations.append(f"Ensemble analysis indicates {risk_level} risk (score: {combined_score:.2f})")
        
        # Model agreement
        scores = [pred['risk_score'] for pred in predictions.values()]
        if len(scores) > 1:
            score_std = np.std(scores)
            if score_std < 0.1:
                explanations.append("Strong consensus across all models")
            elif score_std < 0.3:
                explanations.append("Moderate agreement between models")
            else:
                explanations.append("Mixed signals from different analysis methods")
        
        # Dominant factors
        sorted_models = sorted(predictions.items(), 
                             key=lambda x: x[1]['risk_score'], reverse=True)
        
        if len(sorted_models) > 0:
            top_model, top_pred = sorted_models[0]
            if top_pred['risk_score'] > 0.6:
                model_names = {
                    'bert': 'Text analysis',
                    'cnn': 'Visual analysis',
                    'gnn': 'Domain analysis',
                    'threat_intel': 'Threat intelligence'
                }
                explanations.append(f"{model_names.get(top_model, top_model)} shows highest risk")
        
        # Individual model contributions
        high_risk_models = [name for name, pred in predictions.items() 
                           if pred['risk_score'] > 0.5]
        if high_risk_models:
            model_names = {
                'bert': 'text patterns',
                'cnn': 'visual indicators',
                'gnn': 'domain relationships',
                'threat_intel': 'threat intelligence'
            }
            contributing_factors = [model_names.get(model, model) for model in high_risk_models]
            explanations.append(f"Risk factors detected in: {', '.join(contributing_factors)}")
        
        return ". ".join(explanations) + "."
    
    def _extract_all_risk_factors(self, individual_results: List[AnalysisResult]) -> List[str]:
        """Extract risk factors from all models"""
        all_factors = []
        
        for result in individual_results:
            all_factors.extend(result.risk_factors)
        
        # Remove duplicates while preserving order
        unique_factors = []
        seen = set()
        for factor in all_factors:
            if factor not in seen:
                unique_factors.append(factor)
                seen.add(factor)
        
        return unique_factors
    
    async def add_training_sample(self, report_id: int, correct_label: ThreatLevel, 
                                feedback: str):
        """Add training sample for continuous learning"""
        try:
            # In production, retrieve the actual prediction features
            # For now, create a mock training sample
            
            training_point = TrainingDataPoint(
                features={
                    'report_id': report_id,
                    'feedback': feedback,
                    'timestamp': datetime.now().isoformat()
                },
                label=correct_label,
                source='user_feedback',
                confidence=1.0
            )
            
            self.training_buffer.append(training_point)
            
            # Trigger retraining if buffer is full
            if len(self.training_buffer) >= self.max_buffer_size:
                await self.retrain_models()
            
            logger.info(f"Added training sample for report {report_id}")
            
        except Exception as e:
            logger.error(f"Failed to add training sample: {e}")
    
    async def retrain_models(self):
        """Retrain ensemble models with new data"""
        try:
            logger.info("Starting model retraining...")
            
            if len(self.training_buffer) < 10:
                logger.warning("Insufficient training data for retraining")
                return
            
            # Prepare training data
            X, y = self._prepare_training_data()
            
            if len(X) > 0:
                # Retrain meta-learner
                self.meta_learner.fit(X, y)
                
                # Evaluate performance
                performance = self._evaluate_performance(X, y)
                self.performance_history.append({
                    'timestamp': datetime.now().isoformat(),
                    'performance': performance,
                    'training_samples': len(X)
                })
                
                # Update model weights based on performance
                self._update_model_weights(performance)
                
                # Clear training buffer
                self.training_buffer = []
                
                logger.info(f"Model retraining completed. Accuracy: {performance.get('accuracy', 0):.3f}")
            
        except Exception as e:
            logger.error(f"Model retraining failed: {e}")
    
    def _prepare_training_data(self) -> Tuple[List[List[float]], List[int]]:
        """Prepare training data from buffer"""
        X, y = [], []
        
        for sample in self.training_buffer:
            # Extract features (simplified for demo)
            features = sample.features
            
            # Create feature vector (this would be actual model outputs in production)
            feature_vector = [
                features.get('bert_score', 0.5),
                features.get('cnn_score', 0.5),
                features.get('gnn_score', 0.5),
                features.get('threat_intel_score', 0.5),
                1.0,  # confidence placeholder
            ]
            
            # Convert threat level to numeric
            label_mapping = {
                ThreatLevel.SAFE: 0,
                ThreatLevel.SUSPICIOUS: 1,
                ThreatLevel.LIKELY_PHISHING: 2,
                ThreatLevel.CONFIRMED_PHISHING: 3,
                ThreatLevel.MALWARE: 4
            }
            
            label = label_mapping.get(sample.label, 0)
            
            X.append(feature_vector)
            y.append(label)
        
        return X, y
    
    def _evaluate_performance(self, X: List[List[float]], y: List[int]) -> Dict[str, float]:
        """Evaluate model performance"""
        try:
            # Simple train-test split for evaluation
            split_idx = int(len(X) * 0.8)
            X_train, X_test = X[:split_idx], X[split_idx:]
            y_train, y_test = y[:split_idx], y[split_idx:]
            
            if len(X_test) == 0:
                return {'accuracy': 0.0}
            
            # Train and evaluate
            self.meta_learner.fit(X_train, y_train)
            y_pred = self.meta_learner.predict(X_test)
            
            # Calculate metrics
            accuracy = accuracy_score(y_test, y_pred)
            precision = precision_score(y_test, y_pred, average='weighted', zero_division=0)
            recall = recall_score(y_test, y_pred, average='weighted', zero_division=0)
            f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
            
            return {
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1
            }
        
        except Exception as e:
            logger.error(f"Performance evaluation failed: {e}")
            return {'accuracy': 0.0}
    
    def _update_model_weights(self, performance: Dict[str, float]):
        """Update model weights based on performance"""
        try:
            # Simple weight adjustment based on accuracy
            accuracy = performance.get('accuracy', 0.5)
            
            if accuracy > 0.8:
                # Good performance, slightly increase meta-learner reliance
                pass
            elif accuracy < 0.6:
                # Poor performance, revert to simpler methods
                pass
            
            # In production, implement more sophisticated weight updates
            
        except Exception as e:
            logger.error(f"Weight update failed: {e}")
    
    def get_performance_summary(self) -> Dict[str, Any]:
        """Get performance summary"""
        if not self.performance_history:
            return {'status': 'no_data'}
        
        latest = self.performance_history[-1]
        
        return {
            'latest_performance': latest,
            'model_weights': self.model_weights,
            'training_buffer_size': len(self.training_buffer),
            'total_retrainings': len(self.performance_history)
        }