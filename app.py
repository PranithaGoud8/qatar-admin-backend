from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['JWT_SECRET_KEY'] = 'secretkey'

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)

# -------------------- MODELS --------------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class Opportunity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    description = db.Column(db.String(200))
    category = db.Column(db.String(100))
    duration = db.Column(db.String(100))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

# -------------------- AUTH --------------------

@app.route('/signup', methods=['POST'])
def signup():
    data = request.json

    if User.query.filter_by(email=data['email']).first():
        return jsonify({"msg": "User already exists"}), 400

    hashed = bcrypt.generate_password_hash(data['password']).decode('utf-8')
    user = User(email=data['email'], password=hashed)

    db.session.add(user)
    db.session.commit()

    return jsonify({"msg": "User created"})

@app.route('/login', methods=['POST'])
def login():
    data = request.json
    user = User.query.filter_by(email=data['email']).first()

    if user and bcrypt.check_password_hash(user.password, data['password']):
        token = create_access_token(identity=str(user.id))
        return jsonify({"token": token})

    return jsonify({"msg": "Invalid email or password"}), 401

# -------------------- CREATE --------------------

@app.route('/opportunities', methods=['POST'])
@jwt_required()
def create_opportunity():
    data = request.get_json()
    user_id = int(get_jwt_identity())

    new_opp = Opportunity(
        name=data.get("name"),
        description=data.get("description"),
        category=data.get("category"),
        duration=data.get("duration"),
        user_id=user_id
    )

    db.session.add(new_opp)
    db.session.commit()

    return jsonify({
        "message": "Opportunity created",
        "id": new_opp.id
    }), 201

# -------------------- READ ALL --------------------

@app.route('/opportunities', methods=['GET'])
@jwt_required()
def get_opportunities():
    user_id = int(get_jwt_identity())
    opps = Opportunity.query.filter_by(user_id=user_id).all()

    return jsonify([
        {
            "id": o.id,
            "name": o.name,
            "description": o.description,
            "category": o.category,
            "duration": o.duration
        }
        for o in opps
    ])

# -------------------- READ SINGLE --------------------

@app.route('/opportunities/<int:id>', methods=['GET'])
@jwt_required()
def get_single_opportunity(id):
    user_id = int(get_jwt_identity())
    opp = Opportunity.query.get(id)

    if not opp or opp.user_id != user_id:
        return jsonify({"msg": "Unauthorized"}), 403

    return jsonify({
        "id": opp.id,
        "name": opp.name,
        "description": opp.description,
        "category": opp.category,
        "duration": opp.duration
    })

# -------------------- UPDATE --------------------

@app.route('/opportunities/<int:id>', methods=['PUT'])
@jwt_required()
def update_opportunity(id):
    user_id = int(get_jwt_identity())
    data = request.get_json()

    opp = Opportunity.query.get(id)

    if not opp or opp.user_id != user_id:
        return jsonify({"msg": "Unauthorized"}), 403

    opp.name = data.get("name", opp.name)
    opp.description = data.get("description", opp.description)
    opp.category = data.get("category", opp.category)
    opp.duration = data.get("duration", opp.duration)

    db.session.commit()

    return jsonify({"msg": "Updated successfully"})

# -------------------- DELETE --------------------

@app.route('/opportunities/<int:id>', methods=['DELETE'])
@jwt_required()
def delete_opportunity(id):
    user_id = int(get_jwt_identity())
    opp = Opportunity.query.get(id)

    if not opp or opp.user_id != user_id:
        return jsonify({"msg": "Unauthorized"}), 403

    db.session.delete(opp)
    db.session.commit()

    return jsonify({"msg": "Deleted successfully"})

# -------------------- RUN --------------------

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)